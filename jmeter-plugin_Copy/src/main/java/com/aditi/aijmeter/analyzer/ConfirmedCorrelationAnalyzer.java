package com.aditi.aijmeter.analyzer;



import com.aditi.aijmeter.model.AnalysisFinding;
import com.aditi.aijmeter.model.ConfidenceLevel;
import com.aditi.aijmeter.model.SamplerInfo;
import com.aditi.aijmeter.util.DetectionHeuristics;
import com.aditi.aijmeter.util.DetectionRules;

import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Universal confirmed correlation analyzer for enterprise JMeter scripts.
 *
 * Detection flow:
 *  STEP 1 - Extract server-generated candidate values from every response
 *           (JSON body, HTML hidden fields, HTML table rows, response headers,
 *            Set-Cookie, Location redirect, key=value raw text)
 *  STEP 2 - Filter candidates: must look server-generated (UUID, token, numeric ID, etc.)
 *           and must NOT be a user-input field
 *  STEP 3 - Scan later samplers for reuse of the same field in request params, query,
 *           body, JSON body, raw body, request headers, cookies, path
 *  STEP 4 - Build scored finding (CONFIRMED_CORRELATION / ALREADY_HANDLED / NOT_ACTIONABLE)
 *  STEP 5 - Structural fallback when no response data is available
 */
public class ConfirmedCorrelationAnalyzer {

    // Helper: Only allow truly dynamic IDs/tokens for correlation
    private boolean looksLikeDynamicIdOrToken(String key, String value) {
        String v = normalizeValue(value);
        String k = key.toLowerCase(Locale.ROOT);

        if (v.isBlank()) {
            return false;
        }

        if (k.contains("address") || k.contains("name") || k.contains("password")
                || k.contains("city") || k.contains("state") || k.contains("zip")
                || k.contains("email") || k.contains("phone") || k.contains("street")) {
            return false;
        }

        // Generic "id" should NOT accept words like repeatedPassword, username, submitButton
        if (k.equals("id")) {
            return v.matches("\\d{4,}")
                    || v.matches("[a-fA-F0-9\\-]{16,}")
                    || v.matches("[0-9a-fA-F]{8,}");
        }

        if (k.matches(".*(jsessionid|phpsessid|aspsessionid|csrftoken|token|auth|session|sid|xsrf|nonce|state|jti|sub|access|refresh|viewstate|eventvalidation|apikey|transid|transactionid|orderid|cartid|uuid|guid).*")) {
            // Accept hex/UUID tokens
            if (v.matches("[a-fA-F0-9\\-]{8,}") || v.matches("[A-Za-z0-9_\\-/=]{16,}")) {
                return true;
            }
            // Accept dot-separated tokens (Laravel CSRF, JWT-style): segments separated by '.'
            // e.g. 34341.ZN4ZrEmv_...AJxt-3znti2wGLf... or header.payload.signature
            if (v.contains(".") && v.length() >= 20) {
                String[] parts = v.split("\\.");
                if (parts.length >= 2) {
                    boolean allSegmentsNonTrivial = true;
                    for (String part : parts) {
                        if (part.length() < 3) { allSegmentsNonTrivial = false; break; }
                    }
                    if (allSegmentsNonTrivial) return true;
                }
            }
            return false;
        }

        if (k.endsWith("id") && v.matches("\\d{4,}") && !v.matches("(\\d)\\1{3,}")) {
            return true;
        }

        return false;
    }

    /** How many downstream samplers to scan for each source candidate. */
    private static final int MAX_DOWNSTREAM_LOOKAHEAD = 12;
    
    /** Extended lookahead for session/cookie tokens (exact matches) to find all reuses. */
    private static final int MAX_DOWNSTREAM_LOOKAHEAD_SESSION = 50;

    /** For dynamic flow keys (id/token/csrf/etc.), scan entire downstream flow. */
    private static final boolean FULL_DOWNSTREAM_SCAN_FOR_DYNAMIC_KEYS = true;

    // Response-parsing patterns (all generic, no project-specific hardcoding)
    private static final Pattern JSON_STRING_PAIR = Pattern.compile(
            "\"([A-Za-z0-9_\\- ]{2,80})\"\\s*:\\s*\"([^\"]{1,300})\"");
    private static final Pattern JSON_STRING_PAIR_ENCODED = Pattern.compile(
            "&quot;([A-Za-z0-9_\\- ]{2,80})&quot;\\s*:\\s*&quot;([^&]{1,300})&quot;");
    private static final Pattern JSON_NUMERIC_PAIR = Pattern.compile(
            "\"([A-Za-z0-9_\\- ]{2,80})\"\\s*:\\s*([0-9]{1,20})");
    private static final Pattern JSON_NUMERIC_PAIR_ENCODED = Pattern.compile(
            "&quot;([A-Za-z0-9_\\- ]{2,80})&quot;\\s*:\\s*([0-9]{1,20})");
    private static final Pattern HTML_HIDDEN = Pattern.compile(
            "(?i)<input[^>]*name=[\"']([^\"']{2,80})[\"'][^>]*value=[\"']([^\"']{1,300})[\"'][^>]*>");
    // Matches token-like attributes including Vue.js :binding syntax (e.g. :token="&quot;VALUE&quot;")
    private static final Pattern HTML_TOKEN_ATTRIBUTE = Pattern.compile(
            "(?i)[:\\-]?(?:token|csrf|xsrf|auth|nonce|state|jti|sub|oauth|bearer|session|access|refresh|secret|apikey)\\s*=\\s*[\"']?(&quot;)?([A-Za-z0-9_.\\-/@+:=]{5,500})(&quot;)?[\"']?");

    // Used by responseTokenScan() to also extract the attribute name
    private static final Pattern HTML_TOKEN_ATTRIBUTE_WITH_NAME = Pattern.compile(
            "(?i)([:\\-]?(?:token|csrf|xsrf|auth|nonce|state|jti|sub|oauth|bearer|session|access|refresh|secret|apikey))\\s*=\\s*[\"']?(&quot;)?([A-Za-z0-9_.\\-/@+:=]{5,500})(&quot;)?[\"']?");
    private static final Pattern HTML_TABLE_PAIR = Pattern.compile(
            "(?is)<td[^>]*>\\s*([^<]{2,120}?)\\s*</td>\\s*<td[^>]*>\\s*([^<]{1,300}?)\\s*</td>");
        private static final Pattern HTML_META_CONTENT = Pattern.compile(
            "(?is)<meta[^>]*(?:name|property)=[\"']([^\"']{2,100})[\"'][^>]*content=[\"']([^\"']{1,300})[\"'][^>]*>");
        private static final Pattern JS_ASSIGNMENT = Pattern.compile(
            "(?is)(?:var|let|const)?\\s*([A-Za-z_][A-Za-z0-9_\\-]{2,100})\\s*[:=]\\s*[\"']([^\"']{4,300})[\"']");
    private static final Pattern RESPONSE_HEADER_LINE = Pattern.compile(
            "(?m)^([A-Za-z][A-Za-z0-9\\-]{2,60}):\\s*(.{1,300})$");
    private static final Pattern HEADER_PARAM = Pattern.compile(
            "([A-Za-z0-9_\\-]{2,80})=([A-Za-z0-9_\\-./:=#%+]{1,300})");
    private static final Pattern KEY_VALUE_FALLBACK = Pattern.compile(
            "(?i)([A-Za-z0-9_\\-]{2,80})\\s*[=:]\\s*[\"']?([A-Za-z0-9_\\-./:=#%+@~|()\\[\\]{}]{1,500})[\"']?");
    private static final Pattern REQUEST_HEADER_LINE = Pattern.compile(
            "(?m)^([A-Za-z][A-Za-z0-9\\-]{2,60}):\\s*(.{1,300})$");

        /** Generic markup/meta keys that should never drive correlation. */
        private static final Set<String> NON_CORRELATION_GENERIC_KEYS = Set.of(
            "name", "content", "property", "rel", "href", "src", "class", "title",
            "alt", "method", "action", "charset", "http_equiv", "type", "value", "key"
        );

    /** Keys that are clearly user-entered input -- never treat as server-generated. */
    private static final Set<String> USER_INPUT_KEYS = Set.of(
            "username", "user", "password", "pwd", "email", "phone", "mobile",
            "firstname", "lastname", "fname", "lname", "fullname",
            "address", "address1", "address2", "street", "city", "state", "country",
            "zip", "zipcode", "postalcode", "pincode", "pin",
            "quantity", "qty", "price", "amount", "currency", "language", "locale",
            "itemid", "productid", "categoryid", "sku", "skuid", "productname",
            "cardtype", "creditcard", "cvv", "expirydate", "cardnumber",
            "billtofirstname", "billtolastname", "billaddress1", "billaddress2",
            "billcity", "billstate", "billzip", "billcountry",
            "shiptofirstname", "shiptolastname", "shipaddress1", "shipaddress2",
            "shipcity", "shipstate", "shipzip", "shipcountry"
    );

    /** Keys that are pagination/UI controls -- skip from correlation. */
    private static final Set<String> STATIC_CONTROL_KEYS = Set.of(
            "page", "size", "sort", "limit", "offset", "lang", "locale", "version",
            "submitted", "confirmed", "paymentform", "billingform", "enabled", "selected"
    );

    // PATH_PARAM_ALLOWED_KEYS and KEY_ALIASES removed — detection is now fully heuristic
    // (see isPathParamEligible() and canonKey() for universal normalization logic)

    // ──────────────────────────────────────────────────────────────────────────
    // Public entry point
    // ──────────────────────────────────────────────────────────────────────────

    /**
     * Analyzes samplers for confirmed correlation findings.
     * Already-parameterized values and already-correlated URL paths
     * are automatically suppressed — no external state file needed.
     */
public List<AnalysisFinding> analyze(List<SamplerInfo> samplers) {
    if (samplers == null || samplers.isEmpty()) {
        return Collections.emptyList();
    }

    List<AnalysisFinding> findings = new ArrayList<>();
    Set<String> seen = new LinkedHashSet<>();
    // For MISMATCH findings: {dedupe -> [findingListIndex, sourceIndex]} so a nearer source can override an earlier one
    Map<String, int[]> mismatchDedup = new LinkedHashMap<>();
    // For EXACT MATCH findings: same structure — nearest (largest i) source wins
    Map<String, int[]> exactMatchDedup = new LinkedHashMap<>();

    for (int i = 0; i < samplers.size(); i++) {
        SamplerInfo source = samplers.get(i);

        Map<String, Candidate> candidates = extractCandidatesFromResponse(source);
        if (candidates.isEmpty()) {
            continue;
        }

        Set<String> valuesWithSpecificId = new LinkedHashSet<>();

for (Candidate c : candidates.values()) {
    if (!c.key.equals("id") && c.key.endsWith("id")) {
        valuesWithSpecificId.add(c.value);
    }
}

        for (Candidate candidate : candidates.values()) {
            String canonKey = candidate.key;
            String srcValue = candidate.value;

            if (canonKey.equals("id") && valuesWithSpecificId.contains(srcValue)) {
    continue;
}

            if (!isServerGeneratedCandidate(canonKey, srcValue, candidate.sourceLocation)) {
                continue;
            }

            // Skip auto-managed cookies — JMeter's Cookie Manager handles these
            if (isAutoManagedCookie(canonKey)) {
                continue;
            }

            if (!looksLikeDynamicIdOrToken(canonKey, srcValue)) {
                continue;
            }

            boolean echoedInSource = isEchoedInSource(source, candidate);
            if (echoedInSource
                    && !isTrustedHeaderOrCookieSource(candidate)
                    && !hasTrustedBodyEvidenceForCandidate(source, candidate, srcValue)) {
                continue;
            }

            int maxJ = samplers.size();

            for (int j = i + 1; j < maxJ; j++) {
                SamplerInfo target = samplers.get(j);

                RequestMatch match = findDownstreamUsage(target, canonKey, srcValue);
                if (!match.found) {
                    continue;
                }

                String targetValue = normalizeValue(match.value);

                if (targetValue.isBlank()) {continue;}

                // Skip values that look like raw Cookie header strings (e.g. "XSRF-TOKEN=abc; laravel_session=xyz")
                if (looksLikeCookieString(targetValue)) {
                    continue;
                }

                    if (targetValue.equalsIgnoreCase("undefined")
                            || targetValue.equalsIgnoreCase("null")
                            || targetValue.equalsIgnoreCase("true")
                            || targetValue.equalsIgnoreCase("false")) {
                        continue;
                    }

                    if (canonKey.equals("id")
                            && match.originalKey.equalsIgnoreCase("id")
                            && !areEquivalentCorrelationValues(srcValue, targetValue)) {
                        continue;
                    }

                boolean exactMatch =
                        areEquivalentCorrelationValues(srcValue, targetValue);

                boolean mismatch =
                        !areEquivalentCorrelationValues(srcValue, targetValue)
                                && hasDynamicKeyHint(canonKey)
                                && !isSessionCorrelationKey(canonKey)
                                // Reject mismatches where the two values are radically different in length
                                // (e.g. a 32-char siteToken matched to a 180-char AntiForgery token) —
                                // those are different token types that only share a key-name substring.
                                && isCompatibleValueShape(srcValue, targetValue);

                if (!exactMatch && !mismatch) {
                    continue;
                }

                String fieldName = chooseFieldName(canonKey, match.originalKey);
                String varName = chooseVariableName(canonKey, match.originalKey);

                String reason = buildReason(
                        "CONFIRMED_CORRELATION",
                        source,
                        target,
                        srcValue,
                        targetValue,
                        fieldName,
                        mismatch
                );

                String suggestion = buildSuggestion(
                        "CONFIRMED_CORRELATION",
                        source,
                        target,
                        srcValue,
                        targetValue,
                        varName
                );

                String dedupe = target.getName()
                        + "|" + chooseFieldName(canonKey, match.originalKey).toLowerCase(Locale.ROOT)
                        + "|" + targetValue
                        + "|" + match.location;

                // For MISMATCH: nearest preceding source wins.
                // e.g. for a login POST, the GET login page (nearest) is the correct extractor source,
                // not the home page (earliest) which happens to share the same key name.
                if (mismatch) {
                    // Skip if an exact match already claimed this target
                    if (seen.contains(dedupe)) continue;
                    int[] existingEntry = mismatchDedup.get(dedupe);
                    if (existingEntry != null) {
                        if (i > existingEntry[1]) {
                            // Nearer source — rebuild finding and replace the earlier one in-place
                            String nearerReason = buildReason("CONFIRMED_CORRELATION", source, target,
                                    srcValue, targetValue, fieldName, true);
                            String nearerSuggestion = buildSuggestion("CONFIRMED_CORRELATION", source, target,
                                    srcValue, targetValue, varName);
                            AnalysisFinding replacement = new AnalysisFinding(
                                    "CONFIRMED_CORRELATION", fieldName, targetValue,
                                    target.getName(), nearerReason, nearerSuggestion);
                            replacement.setExtractedValue(srcValue);
                            replacement.setSourceSamplerName(source.getName());
                            replacement.setSourceLocation(candidate.sourceLocation);
                            replacement.setTargetSamplerName(target.getName());
                            replacement.setTargetLocation(humanReadableLocation(match.location));
                            replacement.setTargetOriginalKey(match.originalKey.isBlank() ? canonKey : match.originalKey);
                            replacement.setExtractorType(candidate.extractorType);
                            replacement.setExtractorPattern(candidate.extractorPattern);
                            replacement.addLocation("Extractor source: " + source.getName());
                            replacement.addLocation("Usage sampler: " + target.getName());
                            replacement.addLocation("Target location: " + humanReadableLocation(match.location));
                            replacement.deduplicateLocations();
                            findings.set(existingEntry[0], replacement);
                            existingEntry[1] = i;
                            seen.add("SRC|" + source.getName() + "|" + canonKey + "|" + srcValue);
                            seen.add("SRC_VALUE|" + source.getName() + "|" + srcValue);
                        }
                        continue;
                    }
                    mismatchDedup.put(dedupe, new int[]{findings.size(), i});
                } else {
                    // Exact match: nearest (largest i) source wins.
                    int[] existingExact = exactMatchDedup.get(dedupe);
                    if (existingExact != null) {
                        if (i > existingExact[1]) {
                            // Nearer source — rebuild finding and replace in-place
                            String nearerReason = buildReason("CONFIRMED_CORRELATION", source, target,
                                    srcValue, targetValue, fieldName, false);
                            String nearerSuggestion = buildSuggestion("CONFIRMED_CORRELATION", source, target,
                                    srcValue, targetValue, varName);
                            AnalysisFinding replacement = new AnalysisFinding(
                                    "CONFIRMED_CORRELATION", fieldName, targetValue,
                                    target.getName(), nearerReason, nearerSuggestion);
                            replacement.setExtractedValue(srcValue);
                            replacement.setSourceSamplerName(source.getName());
                            replacement.setSourceLocation(candidate.sourceLocation);
                            replacement.setTargetSamplerName(target.getName());
                            replacement.setTargetLocation(humanReadableLocation(match.location));
                            replacement.setTargetOriginalKey(match.originalKey.isBlank() ? canonKey : match.originalKey);
                            replacement.setExtractorType(candidate.extractorType);
                            replacement.setExtractorPattern(candidate.extractorPattern);
                            replacement.addLocation("Extractor source: " + source.getName());
                            replacement.addLocation("Usage sampler: " + target.getName());
                            replacement.addLocation("Target location: " + humanReadableLocation(match.location));
                            replacement.deduplicateLocations();
                            findings.set(existingExact[0], replacement);
                            existingExact[1] = i;
                            seen.add("SRC|" + source.getName() + "|" + canonKey + "|" + srcValue);
                            seen.add("SRC_VALUE|" + source.getName() + "|" + srcValue);
                        }
                        continue;
                    }
                    exactMatchDedup.put(dedupe, new int[]{findings.size(), i});
                    seen.add(dedupe);
                    // Exact match found: null-out any prior MISMATCH for the same target+field
                    String targetPrefix = target.getName() + "|"
                            + chooseFieldName(canonKey, match.originalKey).toLowerCase(Locale.ROOT) + "|";
                    for (Map.Entry<String, int[]> mdEntry : mismatchDedup.entrySet()) {
                        if (mdEntry.getKey().startsWith(targetPrefix)) {
                            int mIdx = mdEntry.getValue()[0];
                            if (mIdx >= 0 && mIdx < findings.size()) {
                                findings.set(mIdx, null); // null-out superseded mismatch
                            }
                        }
                    }
                }

                AnalysisFinding finding = new AnalysisFinding(
                        "CONFIRMED_CORRELATION",
                        fieldName,
                        targetValue,
                        target.getName(),
                        reason,
                        suggestion
                );

                finding.setExtractedValue(srcValue);
                finding.setSourceSamplerName(source.getName());
                finding.setSourceLocation(candidate.sourceLocation);
                finding.setTargetSamplerName(target.getName());
                finding.setTargetLocation(humanReadableLocation(match.location));
                finding.setTargetOriginalKey(match.originalKey.isBlank() ? canonKey : match.originalKey);
                finding.setExtractorType(candidate.extractorType);
                finding.setExtractorPattern(candidate.extractorPattern);

                finding.addLocation("Extractor source: " + source.getName());
                finding.addLocation("Usage sampler: " + target.getName());
                finding.addLocation("Target location: " + humanReadableLocation(match.location));
                finding.deduplicateLocations();

                findings.add(finding);
                // Mark this source candidate as confirmed so candidateBackedTokenScan can skip it
                seen.add("SRC|" + source.getName() + "|" + canonKey + "|" + srcValue);
                // Also mark by value alone so same value under a different key name is not re-emitted
                seen.add("SRC_VALUE|" + source.getName() + "|" + srcValue);
            }
        }
    }

    findings = runAllFallbacks(samplers, findings, seen);
    List<AnalysisFinding> merged = mergeBySource(findings);
    annotateSharedVariableNames(merged);
    return merged;
}

    /**
     * When multiple findings share the same field name but have different source samplers
     * (e.g. two separate _token extractions for register and login flows), appends a note
     * to each finding's suggestion clarifying that the same variable name can be reused.
     */
    private void annotateSharedVariableNames(List<AnalysisFinding> findings) {
        // Count how many findings share each field name
        Map<String, Long> fieldCount = new LinkedHashMap<>();
        for (AnalysisFinding f : findings) {
            if (f == null) continue;
            String key = safe(f.getKey());
            fieldCount.merge(key, 1L, Long::sum);
        }
        for (AnalysisFinding f : findings) {
            if (f == null) continue;
            String key = safe(f.getKey());
            if (fieldCount.getOrDefault(key, 0L) > 1) {
                String varName = chooseVariableName(canonKey(key), key);
                String note = "\n     Note: The same variable name ${" + varName + "} can be reused across all flows. "
                        + "Each extractor overwrites the variable at the right point in the script — no separate variable names needed.";
                String current = safe(f.getSuggestion());
                if (!current.contains("same variable name")) {
                    f.setSuggestion(current + note);
                }
            }
        }
    }

    private List<AnalysisFinding> runAllFallbacks(List<SamplerInfo> samplers,
                                                   List<AnalysisFinding> findings,
                                                   Set<String> seen) {
        boolean hasRealFindings = findings.stream().anyMatch(f -> f != null);
        if (!hasRealFindings) {
            findings.addAll(structuralFallback(samplers, seen));
        }
        if (!hasRealFindings && findings.isEmpty()) {
            findings.addAll(tokenFocusedFallback(samplers, seen));
        }
        // Always scan for HTML attribute tokens (CSRF, auth, nonce etc.)
        findings.addAll(responseTokenScan(samplers, seen));
        // Always report token-keyed response candidates that had no confirmed downstream match
        findings.addAll(candidateBackedTokenScan(samplers, seen));
        return findings;
    }

    /**
     * Scans every sampler's response body for token-like attributes (including Vue.js :binding).
     * Reports ONLY the FIRST sampler that serves each distinct token key — a single extractor
     * placed there covers all downstream usages. Subsequent samplers returning the same key
     * are added as additional "Also present in" location notes rather than separate findings.
     */
    /**
     * Scans every sampler's response body for token-like attributes.
     * Reports ONLY the FIRST sampler that serves each distinct token key.
     * Subsequent samplers returning the same key are added as location notes.
     */
    private List<AnalysisFinding> responseTokenScan(List<SamplerInfo> samplers, Set<String> seen) {
        List<AnalysisFinding> findings = new ArrayList<>();
        Map<String, AnalysisFinding> firstFindingPerKey = new LinkedHashMap<>();

        // FIX: Build a value-only flat set from ALL SRC_VALUE entries across ALL samplers.
        // This prevents emitting a finding for sampler A when sampler B already confirmed
        // the same value (e.g. home-139 and register-145 return the same CSRF token value,
        // but only register-145 was confirmed by the main loop as the correct source).
        Set<String> allConfirmedValues = new LinkedHashSet<>();
        for (String entry : seen) {
            if (entry.startsWith("SRC_VALUE|")) {
                String[] parts = entry.split("\\|", 3);
                if (parts.length == 3) allConfirmedValues.add(parts[2]);
            }
        }

        for (SamplerInfo sampler : samplers) {
            String responseBody = safe(sampler.getResponseBody());
            if (responseBody.isBlank()) continue;

            // Per-sampler value dedup: avoid emitting two findings for the same value
            // under different key names within the same response.
            Set<String> valuesEmittedThisSampler = new LinkedHashSet<>();

            Matcher m = HTML_TOKEN_ATTRIBUTE_WITH_NAME.matcher(responseBody);
            while (m.find()) {
                String rawAttrName = m.group(1).replaceFirst("^[:\\-]", "").toLowerCase(Locale.ROOT);
                String rawValue    = m.group(3);
                if (rawValue == null || rawValue.isBlank() || rawValue.length() < 5) continue;

                // Skip static layout attributes
                if (rawAttrName.equals("id") && rawValue.matches("[a-z_\\-]+")) continue;

                // FIX: Skip if this value was already confirmed by the main loop
                // for ANY sampler (not just the current one).
                if (allConfirmedValues.contains(rawValue)) continue;

                // Per-sampler: skip duplicate values under different key names.
                if (!valuesEmittedThisSampler.add(rawValue)) continue;

                // If already emitted for this key, just add a location note
                AnalysisFinding existing = firstFindingPerKey.get(rawAttrName);
                if (existing != null) {
                    existing.addLocation("Also present in: " + sampler.getName());
                    existing.deduplicateLocations();
                    continue;
                }

                // Only emit a finding if some later sampler actually sends this value —
                // otherwise it's noise (token in response that nobody consumes).
                // We check against the full request data of all samplers after this one.
                boolean consumedDownstream = false;
                int srcIdx = samplers.indexOf(sampler);
                for (int di = srcIdx + 1; di < samplers.size(); di++) {
                    SamplerInfo ds = samplers.get(di);
                    String reqData = safe(ds.getRequestData()) + safe(ds.getBody());
                    Map<String, String> allDsReq = new LinkedHashMap<>(ds.getParameters());
                    allDsReq.putAll(ds.getQueryPairs());
                    allDsReq.putAll(ds.getBodyPairs());
                    if (allDsReq.containsValue(rawValue) || reqData.contains(rawValue)) {
                        consumedDownstream = true;
                        break;
                    }
                }
                if (!consumedDownstream) continue;

                String dedupe = "RESP_TOKEN|" + sampler.getName() + "|" + rawAttrName + "|" + rawValue;
                if (!seen.add(dedupe)) continue;

                String varName = "corr_" + rawAttrName.replaceAll("[^A-Za-z0-9_]", "_");
                String ep = "(?i)[:\\-]?" + escapeRegexForExtractor(rawAttrName)
                        + "\\s*=\\s*[\"']?(?:&quot;)?([A-Za-z0-9_.\\-/@+:=]{5,500})(?:&quot;)?[\"']?";

                AnalysisFinding finding = new AnalysisFinding(
                        "CONFIRMED_CORRELATION",
                        rawAttrName,
                        rawValue,
                        sampler.getName(),
                        "Dynamic token '" + rawAttrName + "' found in response of '"
                                + sampler.getName() + "'. Value changes every execution — must be extracted at runtime.",
                        "Add a Regex Extractor AFTER '" + sampler.getName() + "':\n"
                                + "  Reference Name : " + varName + "\n"
                                + "  Regex          : " + ep + "\n"
                                + "  Template       : $1$\n"
                                + "Then replace every hardcoded occurrence with ${" + varName + "}"
                );

                finding.setExtractedValue(rawValue);
                finding.setSourceSamplerName(sampler.getName());
                finding.setSourceLocation("Response Body (HTML Attribute)");
                finding.setTargetSamplerName("Any downstream sampler using this value");
                finding.setTargetLocation("Request body / query param");
                finding.setTargetOriginalKey(rawAttrName);
                finding.setExtractorType("Regex Extractor");
                finding.setExtractorPattern(ep);

                findings.add(finding);
                firstFindingPerKey.put(rawAttrName, finding);
                // Mark value as seen so candidateBackedTokenScan won't re-emit it
                seen.add("SRC_VALUE|" + sampler.getName() + "|" + rawValue);
            }
        }
        return findings;
    }

    // ──────────────────────────────────────────────────────────────────────────
    // STEP 1 - Response value extraction
    // ──────────────────────────────────────────────────────────────────────────

    private Map<String, Candidate> extractCandidatesFromResponse(SamplerInfo sampler) {
        Map<String, Candidate> candidates = new LinkedHashMap<>();
        String responseBody    = safe(sampler.getResponseBody());
        String responseHeaders = safe(sampler.getResponseHeaders());

        // 1. Response headers (Set-Cookie, Location, X-Auth-Token, custom tokens)
        extractFromResponseHeaders(responseHeaders, candidates);

        // 2. JSON string pairs (real quotes)
        extractWithPattern(responseBody, JSON_STRING_PAIR, candidates,
                "Response Body (JSON)", "Regex Extractor",
            (k, v) -> "\"" + escapeRegexForExtractor(k) + "\"\\s*:\\s*\"([^\"]+)\"");

        // 2b. HTML-encoded JSON string pairs (&quot;key&quot;: &quot;value&quot;)
        // Common when JSON is embedded in a <pre> block in HTML responses
        extractWithPattern(responseBody, JSON_STRING_PAIR_ENCODED, candidates,
                "Response Body (JSON)", "Regex Extractor",
            (k, v) -> "&quot;" + escapeRegexForExtractor(k) + "&quot;\\s*:\\s*&quot;([^&]+)&quot;");

        // 3. JSON numeric pairs (real quotes)
        extractWithPattern(responseBody, JSON_NUMERIC_PAIR, candidates,
                "Response Body (JSON)", "Regex Extractor",
            (k, v) -> "\"" + escapeRegexForExtractor(k) + "\"\\s*:\\s*([0-9]+)");

        // 3b. HTML-encoded JSON numeric pairs
        extractWithPattern(responseBody, JSON_NUMERIC_PAIR_ENCODED, candidates,
                "Response Body (JSON)", "Regex Extractor",
            (k, v) -> "&quot;" + escapeRegexForExtractor(k) + "&quot;\\s*:\\s*([0-9]+)");

        // 4. HTML hidden inputs
        extractHiddenInputs(responseBody, candidates);

        // 5. HTML table label/value rows
        extractHtmlTablePairs(responseBody, candidates);

        // 5b. HTML meta name/property content pairs (csrf-token, auth-token, etc.)
        extractMetaTagPairs(responseBody, candidates);

        // 5c. Script assignment pairs (window token bootstrap values)
        extractScriptAssignments(responseBody, candidates);

        // 5d. HTML tag attributes with token-like names (token="...", csrf="...", etc.)
        extractTokenAttributes(responseBody, candidates);

        // 6. Generic key=value / key:value fallback
        extractWithPattern(responseBody, KEY_VALUE_FALLBACK, candidates,
                "Response Body", "Regex Extractor",
            (k, v) -> escapeRegexForExtractor(k) + "=([A-Za-z0-9_\\-\\.]{1,200})");

        return candidates;
    }

    private void extractFromResponseHeaders(String headers, Map<String, Candidate> candidates) {
        if (headers.isBlank()) {
            return;
        }
        Matcher lineMatcher = RESPONSE_HEADER_LINE.matcher(headers);
        while (lineMatcher.find()) {
            String headerName  = lineMatcher.group(1).trim();
            String headerValue = lineMatcher.group(2).trim();

            // Full header value
            putCandidate(candidates, headerName, headerValue,
                    "Response Header", "Regex Extractor",
                    escapeRegexForExtractor(headerName) + ":\\s*([^;\\r\\n]{1,300})");

            // Embedded params (Location redirect, Set-Cookie cookie values)
            Matcher paramMatcher = HEADER_PARAM.matcher(headerValue);
            while (paramMatcher.find()) {
                String paramKey = paramMatcher.group(1).trim();
                String paramVal = normalizeValue(paramMatcher.group(2));
                if (isServerGeneratedCandidate(canonKey(paramKey), paramVal,
                    "Response Header (" + headerName + ")")) {
                    putCandidate(candidates, paramKey, paramVal,
                            "Response Header (" + headerName + ")", "Regex Extractor",
                            escapeRegexForExtractor(headerName) + ":\\s*.*"
                                + escapeRegexForExtractor(paramKey) + "=([A-Za-z0-9_\\-./:=#%+]+)");
                }
            }
        }
    }

    private void extractHiddenInputs(String body, Map<String, Candidate> candidates) {
        Matcher m = HTML_HIDDEN.matcher(body);
        while (m.find()) {
            String rawKey = m.group(1);
            String ep = "name=\"" + escapeRegexForExtractor(rawKey) + "\"[^>]*value=\"([^\"]+)\"";
            putCandidate(candidates, rawKey, m.group(2),
                    "Response Body (HTML hidden field)", "Regex Extractor", ep);
        }
    }

    private void extractHtmlTablePairs(String body, Map<String, Candidate> candidates) {
        Matcher m = HTML_TABLE_PAIR.matcher(body);
        while (m.find()) {
            String rawKey   = m.group(1).trim();
            String rawValue = m.group(2).trim();
            String ep = buildHtmlTableRegexExtractorPattern(rawKey, rawValue);
            putCandidate(candidates, rawKey, rawValue,
                    "Response Body (HTML table)", "Regex Extractor", ep);
        }
    }

    private void extractMetaTagPairs(String body, Map<String, Candidate> candidates) {
        Matcher m = HTML_META_CONTENT.matcher(body);
        while (m.find()) {
            String rawKey = m.group(1);
            String rawValue = m.group(2);
            String ep = "<meta[^>]*(?:name|property)=\"" + escapeRegexForExtractor(rawKey)
                    + "\"[^>]*content=\"([^\"]+)\"";
            putCandidate(candidates, rawKey, rawValue,
                    "Response Body (HTML meta)", "Regex Extractor", ep);
        }
    }

    private void extractScriptAssignments(String body, Map<String, Candidate> candidates) {
        Matcher m = JS_ASSIGNMENT.matcher(body);
        while (m.find()) {
            String rawKey = m.group(1);
            String rawValue = m.group(2);
            String ep = "(?:var|let|const)?\\s*" + escapeRegexForExtractor(rawKey)
                    + "\\s*[:=]\\s*[\"']([^\"']+)[\"']";
            putCandidate(candidates, rawKey, rawValue,
                    "Response Body (Script)", "Regex Extractor", ep);
        }
    }

    private void extractTokenAttributes(String body, Map<String, Candidate> candidates) {
        Matcher m = HTML_TOKEN_ATTRIBUTE_WITH_NAME.matcher(body);
        while (m.find()) {
            // group(1)=attr name (may have : prefix), group(2)=optional &quot;, group(3)=value
            String rawValue = m.group(3);
            if (rawValue == null || rawValue.isBlank() || rawValue.length() < 5) {
                continue;
            }
            String attributeName = m.group(1).replaceFirst("^[:\\-]", "").toLowerCase();
            String ep = "(?i)[:\\-]?" + escapeRegexForExtractor(attributeName)
                    + "\\s*=\\s*[\"']?(?:&quot;)?([A-Za-z0-9_.\\-/@+:=]{5,500})(?:&quot;)?[\"']?";
            putCandidate(candidates, attributeName, rawValue,
                    "Response Body (HTML Attribute)", "Regex Extractor", ep);
        }
    }

    private String buildHtmlTableRegexExtractorPattern(String rawKey, String rawValue) {
        String escapedKey = escapeRegexForExtractor(rawKey).replace(" ", "\\s*");
        String normalizedValue = normalizeValue(rawValue);
        boolean numericValue = normalizedValue.replaceFirst("^#", "").matches("\\\\d+");
        String valueGroup = numericValue ? "#?([0-9]+)" : "([^<]+)";
        return "(?is)<td[^>]*>\\s*" + escapedKey
            + "\\s*</td>\\s*<td[^>]*>\\s*"
            + valueGroup + "\\s*</td>";
    }

    private String escapeRegexForExtractor(String value) {
        String input = safe(value);
        String meta = "\\.^$|?*+()[]{}";
        StringBuilder escaped = new StringBuilder(input.length() * 2);
        for (int i = 0; i < input.length(); i++) {
            char ch = input.charAt(i);
            if (meta.indexOf(ch) >= 0) {
                escaped.append('\\');
            }
            escaped.append(ch);
        }
        return escaped.toString();
    }

    @FunctionalInterface
    private interface ExtractorGen {
        String generate(String key, String value);
    }

    private void extractWithPattern(String text, Pattern pattern,
                                    Map<String, Candidate> candidates,
                                    String sourceLocation, String extractorType,
                                    ExtractorGen extGen) {
        Matcher m = pattern.matcher(text);
        while (m.find()) {
            String rawKey = m.group(1);
            String rawVal = m.group(2);
            String ep     = extGen != null ? extGen.generate(rawKey, rawVal) : "";
            putCandidate(candidates, rawKey, rawVal, sourceLocation, extractorType, ep);
        }
    }

    private void putCandidate(Map<String, Candidate> candidates,
                              String rawKey, String rawValue,
                              String sourceLocation, String extractorType, String extractorPattern) {
        String key   = canonKey(rawKey);
        String value = normalizeValue(rawValue);
        if (key.isBlank() || value.isBlank()) {
            return;
        }
        candidates.putIfAbsent(key + "::" + value,
                new Candidate(key, value, sourceLocation, extractorType, extractorPattern));
    }

    private String extractGroupOne(Pattern pattern, String text) {
        Matcher m = pattern.matcher(safe(text));
        return m.find() ? m.group(1) : null;
    }

    // ──────────────────────────────────────────────────────────────────────────
    // STEP 2 - Server-generated classification
    // ──────────────────────────────────────────────────────────────────────────

    private boolean isServerGeneratedCandidate(String canonKey, String value) {
        return isServerGeneratedCandidate(canonKey, value, "");
    }

    private boolean isServerGeneratedCandidate(String canonKey, String value, String sourceLocation) {
        String v = normalizeValue(value).toLowerCase(Locale.ROOT);
        if (canonKey.isBlank() || v.isBlank()) { return false; }
        if (NON_CORRELATION_GENERIC_KEYS.contains(canonKey)) { return false; }
        if (USER_INPUT_KEYS.contains(canonKey)) { return false; }
        if (DetectionHeuristics.containsAnyKeyword(canonKey,
                Set.of("username", "password", "email", "phone", "address", "firstname", "lastname"))) {
            return false;
        }
        if (STATIC_CONTROL_KEYS.contains(canonKey)) { return false; }
        if (v.equals("true") || v.equals("false") || v.equals("null") || v.equals("0") || v.equals("1")) {
            return false;
        }
        if (isDynamicVariable(v)) { return false; }
        if (value.length() < 2 || value.length() > 300) { return false; }
        if (isStaticControlValue(v)) { return false; }
        if (looksLikeCatalogCode(value)) { return false; }
        if (looksLikeStaticMarkupToken(v)) { return false; }
        // Prevent HTML attributes like id="repeatedPassword" from becoming correlation candidates
        if (canonKey.equals("id")
                && safe(sourceLocation).toLowerCase(Locale.ROOT).contains("response body")
                && v.matches("[A-Za-z_\\-]+")) {
        return false;
}

        boolean fromResponseHeader = safe(sourceLocation).toLowerCase(Locale.ROOT).contains("response header");

        // For body-derived pairs, require dynamic key hint to avoid HTML/meta noise.
        if (!fromResponseHeader && !hasDynamicKeyHint(canonKey)) {
            return false;
        }

        if (fromResponseHeader) {
            return hasDynamicKeyHint(canonKey)
                || looksLikeServerFlowValue(value);
        }

        return hasDynamicKeyHint(canonKey)
            && looksLikeServerFlowValue(value);
    }

        private boolean looksLikeStaticMarkupToken(String valueLower) {
        // Examples: msapplication-tileimage, google_quick_search, favicon, stylesheet
        return valueLower.matches("[a-z_\\-]{8,}")
            && !valueLower.matches(".*\\d.*")
            && DetectionHeuristics.containsAnyKeyword(valueLower,
            Set.of("application", "google", "search", "tile", "image", "color",
                "icon", "style", "theme", "manifest", "apple"));
        }

    private boolean hasDynamicKeyHint(String canonKey) {
        // Exact match for the standalone 'id' key — very common server-generated field
        if (canonKey.equals("id")) { return true; }
        // Any key that ends with 'id' and has a meaningful prefix (e.g. userId, orderId)
        if (canonKey.endsWith("id") && canonKey.length() > 2) { return true; }
        return DetectionHeuristics.containsAnyKeyword(canonKey, DetectionRules.DYNAMIC_FLOW_KEYWORDS);
    }

    private boolean looksLikeToken(String value) {
        String v = normalizeValue(value);
        return v.matches("[A-Fa-f0-9\\-]{16,}")
                || v.matches("[A-Za-z0-9_\\-]{16,}")
                || v.matches("[A-Za-z0-9+/=]{20,}");
    }

    private boolean looksLikeServerFlowValue(String value) {
        String v = normalizeValue(value);
        if (v.isBlank()) {
            return false;
        }
        if (DetectionHeuristics.looksLikeDynamicValue(v) || looksLikeToken(v)) {
            return true;
        }
        if (v.length() < 3 || v.length() > 64) {
            return false;
        }
        if (v.matches("(?i)[a-z]{3,}")) {
            return false;
        }
        if (v.matches("\\d{3,}")) {
            return !v.matches("(\\d)\\1{2,}");
        }
        return v.matches("(?i)(?=.*\\d)[a-z0-9_\\-]{4,64}");
    }

    private boolean isStaticControlValue(String valueLower) {
        return valueLower.matches("[a-z]{2}(-[a-z]{2})?")
                || valueLower.matches("v\\d+(\\.\\d+){1,3}")
                || valueLower.matches("(asc|desc|true|false|active|inactive|pending|completed|open|closed)");
    }

    private boolean looksLikeCatalogCode(String value) {
        String v = normalizeValue(value).toUpperCase(Locale.ROOT);
        return v.matches("[A-Z]{2,4}-[A-Z]{2,4}-\\d+")
                || v.matches("[A-Z]{2,4}-\\d{1,5}")
                || v.matches("[A-Z0-9]{2,4}-[A-Z0-9]{2,4}-\\d{1,5}");
    }

    private boolean isTrustedHeaderOrCookieSource(Candidate candidate) {
        String loc = safe(candidate.sourceLocation).toLowerCase(Locale.ROOT);
        return loc.contains("response header");
    }

    private boolean hasTrustedBodyEvidenceForCandidate(SamplerInfo source, Candidate candidate, String sourceValue) {
        String canon = canonKey(candidate.key);
        if (!hasDynamicKeyHint(canon)) {
            return false;
        }

        String normalized = normalizeValue(sourceValue);
        if (normalized.isBlank()) {
            return false;
        }

        String location = safe(candidate.sourceLocation).toLowerCase(Locale.ROOT);
        if (location.contains("response body (json)")
                || location.contains("response body (html hidden field)")
                || location.contains("response body (html table)")) {
            return true;
        }

        String body = safe(source.getResponseBody());
        if (body.isBlank()) {
            return false;
        }

        String rawKey = safe(candidate.key).trim();
        if (rawKey.isBlank()) {
            return false;
        }

        String keyRegex = Pattern.quote(rawKey);
        String valueRegex = Pattern.quote(normalized);
        Pattern evidencePattern = Pattern.compile(
                "(?is)(\"" + keyRegex + "\"\\s*:\\s*\"?#?" + valueRegex + "\"?)"
                        + "|(<input[^>]*name=[\"']" + keyRegex + "[\"'][^>]*value=[\"']#?" + valueRegex + "[\"'])"
                        + "|(" + keyRegex + "\\s*[=:]\\s*#?" + valueRegex + ")");
        return evidencePattern.matcher(body).find();
    }

    private boolean isEchoedInSource(SamplerInfo source, Candidate candidate) {
        String canonKey = safe(candidate.key).trim();
        String srcValue = normalizeValue(candidate.value);
        if (canonKey.isBlank() || srcValue.isBlank()) {
            return false;
        }

        for (Map.Entry<String, String> entry : source.getQueryPairs().entrySet()) {
            if (isKeyMatch(canonKey, canonKey(entry.getKey()))
                    && srcValue.equals(normalizeValue(entry.getValue()))) {
                return true;
            }
        }
        for (Map.Entry<String, String> entry : source.getBodyPairs().entrySet()) {
            if (isKeyMatch(canonKey, canonKey(entry.getKey()))
                    && srcValue.equals(normalizeValue(entry.getValue()))) {
                return true;
            }
        }
        for (Map.Entry<String, String> entry : source.getParameters().entrySet()) {
            if (isKeyMatch(canonKey, canonKey(entry.getKey()))
                    && srcValue.equals(normalizeValue(entry.getValue()))) {
                return true;
            }
        }

        String requestHeadersText = extractHeadersFromRequestData(safe(source.getRequestData()));
        Matcher reqHdr = REQUEST_HEADER_LINE.matcher(requestHeadersText);
        while (reqHdr.find()) {
            String headerName = safe(reqHdr.group(1)).trim();
            String headerValue = normalizeValue(reqHdr.group(2));
            if (isKeyMatch(canonKey, canonKey(headerName)) && srcValue.equals(headerValue)) {
                return true;
            }

            

            Matcher headerParam = HEADER_PARAM.matcher(headerValue);
            while (headerParam.find()) {
                String paramKey = safe(headerParam.group(1)).trim();
                String paramVal = normalizeValue(headerParam.group(2));
                if (isKeyMatch(canonKey, canonKey(paramKey)) && srcValue.equals(paramVal)) {
                    return true;
                }
            }
        }

        return false;
    }

    // ──────────────────────────────────────────────────────────────────────────
    // STEP 3 - Downstream usage detection
    // ──────────────────────────────────────────────────────────────────────────

    private RequestMatch findDownstreamUsage(SamplerInfo sampler,
                                             String sourceCanonKey, String sourceValue) {
        for (Map.Entry<String, String> e : sampler.getQueryPairs().entrySet()) {
            if (isKeyMatch(sourceCanonKey, canonKey(e.getKey()))) {
                return new RequestMatch(true, e.getValue(), "query_param", e.getKey());
            }
        }
        for (Map.Entry<String, String> e : sampler.getBodyPairs().entrySet()) {
            if (isKeyMatch(sourceCanonKey, canonKey(e.getKey()))) {
                return new RequestMatch(true, e.getValue(), "form_body_param", e.getKey());
            }
        }
        for (Map.Entry<String, String> e : sampler.getParameters().entrySet()) {
            if (isKeyMatch(sourceCanonKey, canonKey(e.getKey()))) {
                return new RequestMatch(true, e.getValue(), "request_param", e.getKey());
            }
        }

        String requestData = safe(sampler.getRequestData());
        String requestHeadersText = extractHeadersFromRequestData(requestData);
        String requestDataBodyText = extractBodyFromRequestData(requestData);
        String reqBodyText = requestDataBodyText + "\n" + safe(sampler.getBody());

        Matcher jsonStr = JSON_STRING_PAIR.matcher(reqBodyText);
        while (jsonStr.find()) {
            String rawKey = safe(jsonStr.group(1)).trim();
            if (!isAcceptableRequestKey(rawKey)) { continue; }
            if (isKeyMatch(sourceCanonKey, canonKey(rawKey))) {
                return new RequestMatch(true, normalizeValue(jsonStr.group(2)), "json_field", rawKey);
            }
        }
        Matcher jsonNum = JSON_NUMERIC_PAIR.matcher(reqBodyText);
        while (jsonNum.find()) {
            String rawKey = safe(jsonNum.group(1)).trim();
            if (!isAcceptableRequestKey(rawKey)) { continue; }
            if (isKeyMatch(sourceCanonKey, canonKey(rawKey))) {
                return new RequestMatch(true, normalizeValue(jsonNum.group(2)), "json_field", rawKey);
            }
        }
        Matcher kv = KEY_VALUE_FALLBACK.matcher(reqBodyText);
        while (kv.find()) {
            String rawKey = safe(kv.group(1)).trim();
            if (!isAcceptableRequestKey(rawKey)) { continue; }
            if (isKeyMatch(sourceCanonKey, canonKey(rawKey))) {
                return new RequestMatch(true, normalizeValue(kv.group(2)), "raw_body", rawKey);
            }
        }

        Matcher reqHdr = REQUEST_HEADER_LINE.matcher(requestHeadersText);
        while (reqHdr.find()) {
            String headerName = safe(reqHdr.group(1)).trim();
            String headerValue = normalizeValue(reqHdr.group(2));
            if (isKeyMatch(sourceCanonKey, canonKey(headerName))) {
                return new RequestMatch(true, headerValue, "request_header", headerName);
            }

            Matcher headerParam = HEADER_PARAM.matcher(headerValue);
            while (headerParam.find()) {
                String paramKey = safe(headerParam.group(1)).trim();
                String paramVal = normalizeValue(headerParam.group(2));
                if (!isAcceptableRequestKey(paramKey)) { continue; }
                if (isKeyMatch(sourceCanonKey, canonKey(paramKey))) {
                    String location = "cookie".equalsIgnoreCase(headerName)
                            ? "request_cookie"
                            : "request_header";
                    return new RequestMatch(true, paramVal, location, paramKey);
                }
            }
        }

        String url = safe(sampler.getUrl());
        // Check if URL already uses a JMeter variable for this key (already correlated)
        if (!url.isBlank()) {
            String urlLower = url.toLowerCase(Locale.ROOT);
            String keyLower = sourceCanonKey.toLowerCase(Locale.ROOT);
            // Match ${customerId}, ${corr_customerId}, ${customerid} etc.
            Pattern urlVarPattern = Pattern.compile(
                    "\\$\\{[^}]*" + Pattern.quote(keyLower) + "[^}]*\\}", Pattern.CASE_INSENSITIVE);
            if (urlVarPattern.matcher(url).find()) {
                return new RequestMatch(true, extractUrlVariable(url, keyLower), "path_param", sourceCanonKey);
            }
        }
        if (!sourceValue.isBlank()
                && isPathParamEligible(sourceCanonKey, sourceValue)
                && url.contains("/" + sourceValue)) {
            return new RequestMatch(true, sourceValue, "path_param", sourceCanonKey);
        }

        return new RequestMatch(false, "", "", "");
    }

    // ──────────────────────────────────────────────────────────────────────────
    // STEP 4 - Confidence scoring
    // ──────────────────────────────────────────────────────────────────────────

    private int scoreCorrelationFinding(Candidate candidate, RequestMatch match,
                                        boolean exactMatch, boolean mismatch, boolean alreadyHandled) {
        int score = 50;

        String loc = safe(candidate.sourceLocation).toLowerCase(Locale.ROOT);
        if (loc.contains("json"))         { score += 20; }
        else if (loc.contains("header"))  { score += 25; }
        else if (loc.contains("hidden"))  { score += 18; }
        else if (loc.contains("table"))   { score += 10; }
        else                              { score += 5;  }

        if (DetectionHeuristics.looksLikeDynamicValue(candidate.value)) { score += 15; }
        if (looksLikeToken(candidate.value))                            { score += 10; }

        if ("json_field".equals(match.location) || "query_param".equals(match.location)) { score += 10; }

        if (alreadyHandled) { score = Math.min(score, 95); }
        if (exactMatch)     { score += 5; }
        if (mismatch)       { score += 10; }

        return Math.max(0, Math.min(100, score));
    }

    // ──────────────────────────────────────────────────────────────────────────
    // STEP 5 - Structural fallback (no runtime response data)
    // ──────────────────────────────────────────────────────────────────────────

    private List<AnalysisFinding> structuralFallback(List<SamplerInfo> samplers, Set<String> seen) {
        List<AnalysisFinding> fallback = new ArrayList<>();

        for (int i = 0; i < samplers.size(); i++) {
            SamplerInfo source = samplers.get(i);
            if (hasUsableResponseData(source)) {
                continue;
            }
            // POST/PUT/PATCH samplers are consumers, not sources — skip as structural source
            String sourceMethod = safe(source.getMethod()).toUpperCase(Locale.ROOT).trim();
            if (sourceMethod.equals("POST") || sourceMethod.equals("PUT") || sourceMethod.equals("PATCH")) {
                continue;
            }

            for (Map.Entry<String, String> e : source.getAllInputs().entrySet()) {
                String rawKey   = safe(e.getKey());
                String srcValue = normalizeValue(e.getValue());
                String canonKey = canonKey(rawKey);

                if (rawKey.isBlank() || srcValue.isBlank()) { continue; }
                if (isDynamicVariable(srcValue)) { continue; }
                if (!isServerGeneratedCandidate(canonKey, srcValue)) { continue; }

                int maxJ = Math.min(samplers.size(), i + 1 + MAX_DOWNSTREAM_LOOKAHEAD);
                for (int j = i + 1; j < maxJ; j++) {
                    SamplerInfo target = samplers.get(j);
                    RequestMatch match = findDownstreamUsage(target, canonKey, srcValue);
                    if (!match.found) { continue; }

                    String targetValue = normalizeValue(match.value);

                    // In static mode (no response data), only flag when target sends the SAME
                    // hardcoded value — that's a credible sign both use the same server-issued token.
                    // Key-name matches with different values have no actionable evidence here.
                    if (!areEquivalentCorrelationValues(srcValue, targetValue)) {
                        continue;
                    }

// Avoid noisy generic id matching across unrelated samplers
if (canonKey.equals("id")
        && match.originalKey.equalsIgnoreCase("id")
        && !areEquivalentCorrelationValues(srcValue, targetValue)) {
    continue;
}

                    String dedupe = "NA|" + source.getName() + "|" + target.getName()
                            + "|" + canonKey + "|" + srcValue + "|" + targetValue + "|" + match.location;
                    if (!seen.add(dedupe)) { continue; }

                    String fieldName = chooseFieldName(canonKey, match.originalKey);
                    String varName   = chooseVariableName(canonKey, match.originalKey);

                    AnalysisFinding finding = new AnalysisFinding(
                            "NOT_ACTIONABLE",
                            fieldName, targetValue, target.getName(),
                            "Potential downstream dependency for field '" + fieldName
                                    + "' detected but source response data is unavailable - cannot confirm.",
                            "Run with AI Correlation Listener active, then use ${"
                                    + varName + "} in '" + target.getName() + "' if confirmed."
                    );
                    finding.setExtractedValue(srcValue);
                    finding.setSourceSamplerName(source.getName());
                    finding.setSourceLocation("Response unavailable");
                    finding.setTargetSamplerName(target.getName());
                    finding.setTargetLocation(humanReadableLocation(match.location));
                    finding.setTargetOriginalKey(match.originalKey.isBlank() ? canonKey : match.originalKey);
                    fallback.add(finding);
                    break;
                }
            }
        }

        return fallback;
    }

    private List<AnalysisFinding> tokenFocusedFallback(List<SamplerInfo> samplers, Set<String> seen) {
        List<AnalysisFinding> fallback = new ArrayList<>();

        for (SamplerInfo sampler : samplers) {

            List<AnalysisFinding> mapFindings = tokenFallbackFromMap(sampler, sampler.getQueryPairs(), "Query Param", seen);
            fallback.addAll(mapFindings);

            mapFindings = tokenFallbackFromMap(sampler, sampler.getBodyPairs(), "Form Param", seen);
            fallback.addAll(mapFindings);

            mapFindings = tokenFallbackFromMap(sampler, sampler.getParameters(), "Request Param", seen);
            fallback.addAll(mapFindings);

            mapFindings = tokenFallbackFromRawText(
                    sampler,
                    safe(sampler.getRequestData()) + "\n" + safe(sampler.getBody()),
                    "Request Data",
                    seen);
            fallback.addAll(mapFindings);

            // Extract hardcoded IDs embedded in the URL path, e.g. /employees/292 or /empNumber/7
            fallback.addAll(tokenFallbackFromUrlPath(sampler, seen));
        }

        return fallback;
    }

    private static final java.util.regex.Pattern URL_PATH_ID_PATTERN =
            java.util.regex.Pattern.compile(
                    "/([a-zA-Z][a-zA-Z0-9_-]{1,60})/([0-9]{2,15})(?:[/?#]|$)");

    // Path segments that carry user-entered values or query semantics, not server-assigned IDs.
    private static final Set<String> URL_SEGMENT_NON_ID = Set.of(
            "amount", "price", "quantity", "qty", "count", "page", "size", "limit", "offset",
            "version", "v", "year", "month", "day", "hour", "minute", "second",
            "width", "height", "depth", "weight", "zip", "postal", "code"
    );

    /**
     * Scans the sampler URL for path segments that look like /resourceName/numericId
     * (e.g. /employees/292, /empNumber/7, /accounts/14565) and emits a POSSIBLE_CORRELATION
     * finding for each one that appears hardcoded.
     */
    private List<AnalysisFinding> tokenFallbackFromUrlPath(SamplerInfo sampler, Set<String> seen) {
        List<AnalysisFinding> findings = new ArrayList<>();
        String url = safe(sampler.getUrl());
        if (url.isBlank()) { return findings; }

        java.util.regex.Matcher m = URL_PATH_ID_PATTERN.matcher(url);
        while (m.find()) {
            String segment = m.group(1);  // e.g. "employees" or "empNumber"
            String rawId   = m.group(2);  // e.g. "292"

            String segLower = segment.toLowerCase(Locale.ROOT);
            // Skip segments that carry user-entered or non-ID values
            if (URL_SEGMENT_NON_ID.contains(segLower)) { continue; }

            // Derive a canonical field key from the path segment.
            // Strip trailing plural 's' so "customers" -> "customerid", "accounts" -> "accountid".
            // Strip "Number" suffix so "empNumber" -> "empid".
            String canon = canonKey(segment);
            String fieldKey;
            if (canon.endsWith("number")) {
                fieldKey = canon.substring(0, canon.length() - "number".length()) + "id";
            } else if (canon.endsWith("id")) {
                fieldKey = canon;
            } else {
                // Strip trailing 's' for plural resource names
                String base = canon.endsWith("s") ? canon.substring(0, canon.length() - 1) : canon;
                fieldKey = base + "id";
            }

            if (!hasDynamicKeyHint(fieldKey)) { continue; }
            if (!looksLikeServerFlowValue(rawId)) { continue; }

            String dedupe = "URL_PATH_ID|" + sampler.getName() + "|" + fieldKey + "|" + rawId;
            if (!seen.add(dedupe)) { continue; }

            String varName = fieldKey;  // e.g. "customerid", "accountid" — consistent with JSON path
            AnalysisFinding finding = new AnalysisFinding(
                    "POSSIBLE CORRELATION",
                    fieldKey,
                    rawId,
                    sampler.getName(),
                    "Hardcoded numeric ID '" + rawId + "' found in URL path segment /" + segment
                            + "/" + rawId + "' of '" + sampler.getName()
                            + "'. This ID was server-assigned and will be different on each replay.",
                    "1. Find the response that first returns this ID (likely a POST that creates the resource).\n"
                            + "2. Add a JSON Extractor under that sampler to capture it into ${" + varName + "}.\n"
                            + "3. Replace the hardcoded '" + rawId + "' in the URL of '" + sampler.getName()
                            + "' with ${" + varName + "}."
            );

            finding.setSourceSamplerName("Not found in recording");
            finding.setSourceLocation("URL path parameter");
            finding.setTargetSamplerName(sampler.getName());
            finding.setTargetLocation("URL Path");
            finding.setTargetOriginalKey(fieldKey);
            finding.setExtractedValue(rawId);
            finding.setExtractorType("JSON Extractor");
            finding.setExtractorPattern("$.." + varName);

            findings.add(finding);
        }
        return findings;
    }

    private List<AnalysisFinding> tokenFallbackFromMap(SamplerInfo sampler,
                                                       Map<String, String> entries,
                                                       String location,
                                                       Set<String> seen) {
        List<AnalysisFinding> findings = new ArrayList<>();
        int matchNum = 0;
        int acceptedNum = 0;
        
        for (Map.Entry<String, String> e : entries.entrySet()) {
            matchNum++;
            String rawKey = safe(e.getKey()).trim();
            String rawValue = normalizeValue(e.getValue());
            String canon = canonKey(rawKey);

            if (rawKey.isBlank() || rawValue.isBlank()) {
                continue;
            }
            if (isDynamicVariable(rawValue)) {
                continue;
            }
            if (isAutoManagedCookie(canon)) {
                continue;
            }
            if (!isTokenLikeRequestKey(canon)) {
                continue;
            }
            if (rawValue.length() < 8) {
                continue;
            }
            if (!isServerGeneratedCandidate(canon, rawValue, "Runtime fallback (request-only evidence)")) {
                continue;
            }

            String dedupe = "TOKEN_FALLBACK|" + sampler.getName() + "|" + canon + "|" + rawValue;
            if (!seen.add(dedupe)) {
                continue;
            }

            acceptedNum++;
            String fieldName = chooseFieldName(canon, rawKey);
            String varName = chooseVariableName(canon, rawKey);
            AnalysisFinding finding = new AnalysisFinding(
                    "NOT_ACTIONABLE",
                    fieldName,
                    rawValue,
                    sampler.getName(),
                    "Token-like request field '" + fieldName + "' in '" + sampler.getName()
                            + "' appears hardcoded but upstream response source was not strictly proven in runtime capture.",
                    "Capture this token from the nearest prior response and replace the hardcoded value with ${"
                            + varName + "}."
            );

            finding.setSourceSamplerName("Not strictly proven");
            finding.setSourceLocation("Runtime fallback (request-only evidence)");
            finding.setTargetSamplerName(sampler.getName());
            finding.setTargetLocation(location);
            finding.setTargetOriginalKey(rawKey);
            finding.setExtractedValue(rawValue);

            finding.setExtractorType("Regex Extractor");
            finding.setExtractorPattern("(?is)(?:name|id|property)=[\"']" + escapeRegexForExtractor(rawKey)
                    + "[\"'][^>]*value=[\"']([^\"']+)");

            findings.add(finding);
        }
        
        return findings;
    }

    private List<AnalysisFinding> tokenFallbackFromRawText(SamplerInfo sampler,
                                                           String rawText,
                                                           String location,
                                                           Set<String> seen) {
        List<AnalysisFinding> findings = new ArrayList<>();
        String text = safe(rawText);
        if (text.isBlank()) {
            return findings;
        }

        Matcher m = KEY_VALUE_FALLBACK.matcher(text);
        int matchNum = 0;
        int acceptedNum = 0;
        while (m.find()) {
            matchNum++;
            String rawKey = safe(m.group(1)).trim();
            String rawValue = normalizeValue(m.group(2));
            String canon = canonKey(rawKey);


            if (rawKey.isBlank() || rawValue.isBlank()) {
                continue;
            }
            if (isDynamicVariable(rawValue)) {
                continue;
            }
            if (isAutoManagedCookie(canon)) {
                continue;
            }
            if (!isTokenLikeRequestKey(canon)) {
                continue;
            }
            if (rawValue.length() < 8) {
                continue;
            }
            if (!isServerGeneratedCandidate(canon, rawValue, "Runtime fallback (raw request evidence)")) {
                continue;
            }

            String dedupe = "TOKEN_FALLBACK|" + sampler.getName() + "|" + canon + "|" + rawValue;
            if (!seen.add(dedupe)) {
                continue;
            }

            acceptedNum++;

            String fieldName = chooseFieldName(canon, rawKey);
            String varName = chooseVariableName(canon, rawKey);
            AnalysisFinding finding = new AnalysisFinding(
                    "NOT_ACTIONABLE",
                    fieldName,
                    rawValue,
                    sampler.getName(),
                    "Token-like request field '" + fieldName + "' in '" + sampler.getName()
                            + "' appears hardcoded and was detected from raw request text capture.",
                    "Capture this token from the nearest prior response and replace the hardcoded value with ${"
                            + varName + "}."
            );

            finding.setSourceSamplerName("Not strictly proven");
            finding.setSourceLocation("Runtime fallback (raw request evidence)");
            finding.setTargetSamplerName(sampler.getName());
            finding.setTargetLocation(location);
            finding.setTargetOriginalKey(rawKey);
            finding.setExtractedValue(rawValue);
            finding.setExtractorType("Regex Extractor");
            finding.setExtractorPattern("(?is)(?:name|id|property)=[\"']" + escapeRegexForExtractor(rawKey)
                    + "[\"'][^>]*value=[\"']([^\"']+)");

            findings.add(finding);
        }
        
        return findings;
    }

    private boolean isTokenLikeRequestKey(String canonKey) {
        if (canonKey.isBlank()) {
            return false;
        }
        if (USER_INPUT_KEYS.contains(canonKey)) {
            return false;
        }
        if (hasDynamicKeyHint(canonKey)) {
            return true;
        }
        return DetectionHeuristics.containsAnyKeyword(canonKey,
                Set.of("token", "csrf", "xsrf", "auth", "session", "nonce", "state",
                       "jti", "sub", "exp", "oauth", "bearer", "access", "refresh",
                       "sessionid", "sid", "secret", "key", "apikey"));
    }

    private boolean hasUsableResponseData(SamplerInfo sampler) {
        return !safe(sampler.getResponseBody()).isBlank()
                || !safe(sampler.getResponseHeaders()).isBlank();
    }

    // ──────────────────────────────────────────────────────────────────────────
    // Reason / suggestion builders
    // ──────────────────────────────────────────────────────────────────────────

    private String buildReason(String title, SamplerInfo source, SamplerInfo target,
                               String srcValue, String targetValue, String fieldName, boolean mismatch) {
        if ("ALREADY_HANDLED".equals(title)) {
            return "Response value '" + srcValue + "' from '" + source.getName()
                    + "' is already parameterized in '" + target.getName()
                    + "' using variable '" + targetValue + "'.";
        }
        if (mismatch) {
            return "Response value '" + srcValue + "' from '" + source.getName()
                    + "' is required in '" + target.getName() + "' for field '" + fieldName
                    + "' but the script uses a different hardcoded value '" + targetValue
                    + "'. MISMATCH: script will fail when the server generates a different value.";
        }
        return "Response value '" + srcValue + "' from '" + source.getName()
                + "' is reused hardcoded in '" + target.getName() + "' for field '" + fieldName
                + "'. Must be extracted and re-injected dynamically.";
    }

    private String buildSuggestion(String title, SamplerInfo source, SamplerInfo target,
                                   String srcValue, String targetValue, String varName) {
        if ("ALREADY_HANDLED".equals(title)) {
            return "Extractor already present under '" + source.getName()
                + "'. Downstream usage is handled with variable '" + targetValue + "'.";
        }
        return "1. Add extractor (Regex/JSON/Boundary) under '" + source.getName()
            + "' to capture '" + srcValue + "' into variable ${" + varName + "}.\n"
            + "2. Replace '" + targetValue + "' in '" + target.getName()
            + "' with ${" + varName + "}.";
    }

    // ──────────────────────────────────────────────────────────────────────────
    // Key matching
    // ──────────────────────────────────────────────────────────────────────────

    private boolean isKeyMatch(String sourceKey, String requestKey) {
        if (sourceKey.equals(requestKey)) { return true; }

        // Allow only token-bounded containment, e.g., get_data_cookie_data_jsessionid contains jsessionid.
        if (sourceKey.length() > 3) {
            String boundedRequest = "_" + requestKey + "_";
            String boundedSource = "_" + sourceKey + "_";
            if (boundedRequest.contains(boundedSource)) {
                return true;
            }
        }

        // If both look like dynamic flow keys, allow suffix alignment (orderid vs cart_orderid).
        if (sourceKey.length() > 4
                && hasDynamicKeyHint(sourceKey)
                && hasDynamicKeyHint(requestKey)
                && requestKey.endsWith(sourceKey)) {
            return true;
        }

        return false;
    }

    /**
     * A key+value pair is eligible for path-param correlation if the key looks like a
     * flow identifier (ends with "id", or is in DYNAMIC_FLOW_KEYWORDS) AND the value
     * looks server-generated or token-like. This replaces the old hardcoded allowlist.
     */
    private boolean isPathParamEligible(String canonKey, String value) {
        return hasDynamicKeyHint(canonKey)
                && looksLikeServerFlowValue(value);
    }

    private String collapsibleSessionFindingKey(String canonKey, String extractedValue) {
        if (!isSessionCorrelationKey(canonKey)) {
            return "";
        }
        String normalizedValue = normalizeValue(extractedValue);
        if (normalizedValue.isBlank()) {
            return "";
        }
        return canonKey + "|" + normalizedValue;
    }

    private boolean isSessionCorrelationKey(String canonKey) {
        return "jsessionid".equals(canonKey) || "sessionid".equals(canonKey);
    }

    // ──────────────────────────────────────────────────────────────────────────
    // Utilities
    // ──────────────────────────────────────────────────────────────────────────

    private String canonKey(String key) {
        String c = safe(key).trim().toLowerCase(Locale.ROOT)
                .replace("-", "_")
                .replace(".", "_")
                .replace(" ", "_")
                .replaceAll("[^a-z0-9_]", "")
                .replaceAll("_+", "_")
                .replaceAll("^_+|_+$", "");
        // Normalize common identifier-synonym suffixes universally
        if (c.endsWith("_id"))     { c = c.substring(0, c.length() - 3) + "id"; }
        if (c.endsWith("_no"))     { c = c.substring(0, c.length() - 3) + "id"; }
        if (c.endsWith("_num"))    { c = c.substring(0, c.length() - 4) + "id"; }
        if (c.endsWith("_number")) { c = c.substring(0, c.length() - 7) + "id"; }
        if (c.endsWith("_ref"))    { c = c.substring(0, c.length() - 4) + "id"; }
        // No-separator "no" suffix: e.g., "orderno" → "orderid", "bookingno" → "bookingid"
        if (!c.contains("_") && c.endsWith("no") && c.length() > 5) {
            c = c.substring(0, c.length() - 2) + "id";
        }
        return c;
    }

    private String normalizeValue(String value) {
        String v = safe(value).trim();
        try { v = URLDecoder.decode(v, StandardCharsets.UTF_8); } catch (Exception ignored) {}
        v = v.replace("&nbsp;", " ").replace("&quot;", "\"").trim();
        v = v.replaceFirst("^#+", "");
        if ((v.startsWith("\"") && v.endsWith("\""))
                || (v.startsWith("'") && v.endsWith("'"))) {
            v = v.substring(1, v.length() - 1).trim();
        }
        return v;
    }

    private String normalizeText(String text) {
        return normalizeValue(safe(text)).toLowerCase(Locale.ROOT);
    }

    private boolean areEquivalentCorrelationValues(String sourceValue, String targetValue) {
        Set<String> sourceVariants = correlationValueVariants(sourceValue);
        Set<String> targetVariants = correlationValueVariants(targetValue);
        for (String sv : sourceVariants) {
            if (targetVariants.contains(sv)) {
                return true;
            }
        }
        return false;
    }

    private Set<String> correlationValueVariants(String value) {
        Set<String> variants = new LinkedHashSet<>();
        String normalized = normalizeValue(value);
        if (normalized.isBlank()) {
            return variants;
        }

        variants.add(normalized);

        String strippedHash = normalized.replaceFirst("^#+", "");
        if (!strippedHash.isBlank()) {
            variants.add(strippedHash);
        }

        String decoded = safe(decodeOnce(normalized)).trim();
        if (!decoded.isBlank()) {
            variants.add(decoded);
            String decodedStrippedHash = decoded.replaceFirst("^#+", "");
            if (!decodedStrippedHash.isBlank()) {
                variants.add(decodedStrippedHash);
            }
        }

        return variants;
    }

    private String decodeOnce(String value) {
        try {
            return URLDecoder.decode(safe(value), StandardCharsets.UTF_8);
        } catch (Exception ignored) {
            return safe(value);
        }
    }

    private boolean isDynamicVariable(String value) {
        String v = normalizeValue(value);
        return v.startsWith("${") && v.endsWith("}");
    }

    private String buildRequestText(SamplerInfo sampler) {
        StringBuilder sb = new StringBuilder();
        sb.append(safe(sampler.getMethod())).append("\n");
        sb.append(safe(sampler.getUrl())).append("\n");
        sampler.getParameters().forEach((k, v) -> sb.append(k).append("=").append(safe(v)).append("\n"));
        sampler.getQueryPairs().forEach((k, v)  -> sb.append(k).append("=").append(safe(v)).append("\n"));
        sampler.getBodyPairs().forEach((k, v)   -> sb.append(k).append("=").append(safe(v)).append("\n"));
        sb.append(safe(sampler.getBody())).append("\n");
        sb.append(safe(sampler.getRequestData()));
        return sb.toString();
    }

    private String chooseVariableName(String canonKey, String originalKey) {
        String preferred = sanitizeKeyForDisplay(originalKey);
        if (!preferred.isBlank()) {
            return preferred.replaceAll("[^a-zA-Z0-9_]", "_").replaceAll("_+", "_");
        }
        String fallback = canonKey.replaceAll("[^a-zA-Z0-9_]", "_");
        return fallback.isBlank() ? "corrValue" : fallback;
    }

    private String chooseFieldName(String canonKey, String originalKey) {
        String preferred = sanitizeKeyForDisplay(originalKey);
        return preferred.isBlank() ? canonKey : preferred;
    }

    private String sanitizeKeyForDisplay(String key) {
        String preferred = safe(key).replaceAll("\\s+", " ").trim();
        preferred = preferred.replaceAll("(?i)^(get|post|put|delete)\\s+data\\s*:\\s*", "");
        preferred = preferred.replaceAll("(?i)^cookie\\s+data\\s*:\\s*", "");
        return preferred;
    }

    private boolean isAcceptableRequestKey(String rawKey) {
        String key = safe(rawKey).trim();
        if (key.isBlank()) { return false; }
        if (key.length() > 80) { return false; }
        if (key.contains("\n") || key.contains("\r")) { return false; }
        if (key.contains(":")) { return false; }
        String lower = key.toLowerCase(Locale.ROOT);
        if (lower.startsWith("get data") || lower.startsWith("post data") || lower.startsWith("cookie data")) {
            return false;
        }
        return true;
    }

    /**
     * Extracts the JMeter variable expression from the URL that matches the given key.
     * e.g. for key "customerid" and url ".../customers/${customerId}/accounts"
     * returns "${customerId}"
     */
    private String extractUrlVariable(String url, String keyLower) {
        Matcher m = Pattern.compile("(\\$\\{[^}]+\\})", Pattern.CASE_INSENSITIVE).matcher(url);
        while (m.find()) {
            String var = m.group(1);
            if (var.toLowerCase(Locale.ROOT).contains(keyLower)) {
                return var;
            }
        }
        return "${" + keyLower + "}";
    }

    private String extractHeadersFromRequestData(String requestData) {
        String data = safe(requestData);
        if (data.isBlank()) {
            return "";
        }
        String[] parts = data.split("\\R\\R", 2);
        return parts.length == 0 ? "" : parts[0].trim();
    }

    private String extractBodyFromRequestData(String requestData) {
        String data = safe(requestData);
        if (data.isBlank()) {
            return "";
        }
        String[] parts = data.split("\\R\\R", 2);
        if (parts.length < 2) {
            return "";
        }
        return parts[1].trim();
    }

    private String humanReadableLocation(String location) {
        return switch (location) {
            case "query_param"     -> "Query Param";
            case "form_body_param" -> "Form Param";
            case "request_param"   -> "Request Param";
            case "json_field"      -> "JSON Field";
            case "raw_body"        -> "Raw Body";
            case "request_header"  -> "Request Header";
            case "request_cookie"  -> "Request Cookie";
            case "path_param"      -> "Path Param";
            default                -> location;
        };
    }

    private String safe(String value) {
        return value == null ? "" : value;
    }

    /**
     * Scans all response candidates for token-like keys (csrf, xsrf, auth, session, etc.)
     * and emits a finding for any that were NOT already confirmed by the main analysis loop.
     * This catches tokens exposed only via meta tags or script assignments whose hardcoded
     * downstream usage wasn't present in the recording (different session values).
     */
    private List<AnalysisFinding> candidateBackedTokenScan(List<SamplerInfo> samplers, Set<String> seen) {
        List<AnalysisFinding> findings = new ArrayList<>();
        // Track the first finding emitted for each token key so subsequent samplers
        // are folded in as "Also present in" notes rather than separate entries.
        Map<String, AnalysisFinding> firstFindingPerKey = new LinkedHashMap<>();
        // Also track all values already emitted (across all keys) to suppress cross-key duplicates
        // e.g. siteToken value already in Finding 1 should not re-appear under generic key "token"
        Set<String> emittedValues = new LinkedHashSet<>();

        for (int si = 0; si < samplers.size(); si++) {
            SamplerInfo sampler = samplers.get(si);
            if (!hasUsableResponseData(sampler)) continue;

            // No point flagging a token in the last sampler — nothing downstream can consume it
            if (si == samplers.size() - 1) continue;

            Map<String, Candidate> candidates = extractCandidatesFromResponse(sampler);
            for (Candidate c : candidates.values()) {
                // Only flag security tokens, not every dynamic ID
                if (!isTokenLikeRequestKey(c.key)) continue;
                if (!looksLikeDynamicIdOrToken(c.key, c.value)) continue;

                // Skip if the main loop already confirmed downstream usage for this candidate
                // (check both key+value and value-only to avoid duplicating across different key names)
                if (seen.contains("SRC|" + sampler.getName() + "|" + c.key + "|" + c.value)) continue;
                if (seen.contains("SRC_VALUE|" + sampler.getName() + "|" + c.value)) continue;
                // Also skip sub-results (e.g. "045-1") when their parent ("045") was already confirmed
                // Use \d{1,2} to avoid stripping 3-digit sampler numbers like "-139".
                String baseSnForCheck = sampler.getName().replaceAll("-\\d{1,2}$", "");
                if (!baseSnForCheck.equals(sampler.getName())
                        && seen.contains("SRC_VALUE|" + baseSnForCheck + "|" + c.value)) continue;
                // Also skip sub-results (e.g. "045-1") when their parent ("045") was already confirmed
                String baseSamplerName = sampler.getName().replaceAll("-\\d+$", "");
                if (!baseSamplerName.equals(sampler.getName())
                        && seen.contains("SRC_VALUE|" + baseSamplerName + "|" + c.value)) continue;

                // Skip if this exact value was already emitted under a different key name
                // (e.g. siteToken value already covered by Finding 1 shouldn't reappear as "token")
                if (emittedValues.contains(c.value)) continue;

                // Deduplicate same value from same sampler (e.g. csrf-token meta + csrfToken JSON)
                String dedupeValue = "CAND_TOKEN|" + sampler.getName() + "|" + c.value;
                if (!seen.add(dedupeValue)) continue;

                // If we already have a finding for this key, just add a location note
                AnalysisFinding existing = firstFindingPerKey.get(c.key);
                if (existing != null) {
                    existing.addLocation("Also present in: " + sampler.getName());
                    existing.deduplicateLocations();
                    continue;
                }

                String varName = "corr_" + c.key.replaceAll("[^A-Za-z0-9_]", "_");
                String ep = safe(c.extractorPattern).isBlank()
                        ? escapeRegexForExtractor(c.key) + "\\s*[=:]\\s*[\"']?([A-Za-z0-9_.\\-/@+:=]{5,500})[\"']?"
                        : c.extractorPattern;

                AnalysisFinding finding = new AnalysisFinding(
                        "CONFIRMED_CORRELATION",
                        c.key,
                        c.value,
                        sampler.getName(),
                        "Dynamic token '" + c.key + "' found in response of '" + sampler.getName()
                                + "' (" + c.sourceLocation + "). Value changes every execution — must be extracted at runtime.",
                        "Add extractor after '" + sampler.getName() + "':\n"
                                + "  Reference Name : " + varName + "\n"
                                + "  Regex          : " + ep + "\n"
                                + "  Template       : $1$\n"
                                + "Then replace every hardcoded occurrence with ${" + varName + "}"
                );

                finding.setExtractedValue(c.value);
                finding.setSourceSamplerName(sampler.getName());
                finding.setSourceLocation(c.sourceLocation);
                finding.setTargetSamplerName("Any downstream sampler using this value");
                finding.setTargetLocation("Request field (downstream usage not captured in recording)");
                finding.setTargetOriginalKey(c.key);
                finding.setExtractorType(c.extractorType);
                finding.setExtractorPattern(ep);

                findings.add(finding);
                firstFindingPerKey.put(c.key, finding);
                emittedValues.add(c.value);
            }
        }
        return findings;
    }

    /**
     * Returns true when a value looks like a raw browser Cookie header string —
     * e.g. "XSRF-TOKEN=eyJ...; laravel_session=eyJ...".
     * Such values are NOT meaningful correlation targets; we want the individual
     * token, not the whole concatenated cookie blob.
     */
    /**
     * Builds a human-readable TOKEN FLOW SUMMARY showing every sampler that
     * contains a token in its response or sends one in its request, with a
     * note explaining whether it was extracted, consumed, or unused.
     */
    public String buildTokenFlowSummary(List<SamplerInfo> samplers, List<AnalysisFinding> findings) {
        if (samplers == null || samplers.isEmpty()) return "";

        // Deduplicate sampler list by name (RuntimeSamplerStore accumulates across runs)
        List<SamplerInfo> uniqueSamplers = new ArrayList<>();
        Set<String> seenSamplerNames = new LinkedHashSet<>();
        for (SamplerInfo s : samplers) {
            if (seenSamplerNames.add(s.getName())) uniqueSamplers.add(s);
        }

        // Pass 1: collect token values per sampler (response and request)
        // responseTokens: samplerName -> list of (key, value) found in response
        // requestTokens:  samplerName -> list of (key, value) sent in request
        Map<String, List<String[]>> responseTokens = new LinkedHashMap<>();
        Map<String, List<String[]>> requestTokens  = new LinkedHashMap<>();

        for (SamplerInfo sampler : uniqueSamplers) {
            // Response side — include both token-like keys AND dynamic ID fields
            if (hasUsableResponseData(sampler)) {
                Map<String, Candidate> candidates = extractCandidatesFromResponse(sampler);
                for (Candidate c : candidates.values()) {
                    if (isAutoManagedCookie(c.key)) continue;
                    boolean relevant = isTokenLikeRequestKey(c.key)
                            || hasDynamicKeyHint(c.key);
                    if (!relevant) continue;
                    if (!looksLikeDynamicIdOrToken(c.key, c.value)) continue;
                    responseTokens.computeIfAbsent(sampler.getName(), k -> new ArrayList<>())
                            .add(new String[]{c.key, c.value});
                }
            }
            // Request side — parse all parameter maps, skip auto-managed cookies and bad keys
            Map<String, String> allReq = new LinkedHashMap<>(sampler.getParameters());
            allReq.putAll(sampler.getQueryPairs());
            allReq.putAll(sampler.getBodyPairs());
            // Fallback: also scan raw requestData for form params that bodyPairs may miss
            // (JMeter samplerData has a "POST data:" header line that corrupts bodyPairs parsing)
            String rawReqData = safe(sampler.getRequestData());
            if (!rawReqData.isBlank()) {
                String bodyText = extractBodyFromRequestData(rawReqData);
                // Strip leading "POST data:" / "PUT data:" / "PATCH data:" label if present
                bodyText = bodyText.replaceFirst("(?i)^(post|put|patch|delete)\\s+data:\\s*\\R?", "").trim();
                if (!bodyText.isBlank() && !bodyText.contains("{")) { // skip JSON bodies (handled via patterns)
                    for (String pair : bodyText.split("&")) {
                        if (!pair.contains("=")) continue;
                        String[] kv2 = pair.split("=", 2);
                        try {
                            String k = java.net.URLDecoder.decode(kv2[0].trim(), StandardCharsets.UTF_8);
                            String v = kv2.length > 1 ? java.net.URLDecoder.decode(kv2[1].trim(), StandardCharsets.UTF_8) : "";
                            if (!k.isBlank() && isAcceptableRequestKey(k)) {
                                allReq.putIfAbsent(k, v);
                            }
                        } catch (Exception ignored) {}
                    }
                }
            }
            for (Map.Entry<String, String> e : allReq.entrySet()) {
                String rawKey = e.getKey();
                if (!isAcceptableRequestKey(rawKey)) continue;
                String ck = canonKey(rawKey);
                if (isAutoManagedCookie(ck)) continue;
                String val = normalizeValue(e.getValue());
                if (val.length() < 4 || isDynamicVariable(val)) continue;
                boolean relevant = isTokenLikeRequestKey(ck)
                        || hasDynamicKeyHint(ck);
                if (!relevant) continue;
                if (!looksLikeDynamicIdOrToken(ck, val)) continue;
                requestTokens.computeIfAbsent(sampler.getName(), k -> new ArrayList<>())
                        .add(new String[]{rawKey, val});
            }
        }

        // URL path findings: extractCandidatesFromResponse never scans the request URL path,
        // so hardcoded IDs embedded in path segments (e.g. /employees/292) are invisible to
        // the token maps above. Inject them here from confirmed/possible findings.
        for (AnalysisFinding f : findings) {
            if (!"URL Path".equalsIgnoreCase(safe(f.getTargetLocation()))) continue;
            String tgt = safe(f.getTargetSamplerName());
            if (tgt.isBlank() || tgt.equals("Any downstream sampler using this value")) continue;
            String rawKey = f.getKey();
            String val = normalizeValue(safe(f.getValue()));
            if (!val.isBlank() && !isDynamicVariable(val)) {
                requestTokens.computeIfAbsent(tgt, k -> new ArrayList<>())
                        .add(new String[]{rawKey, val});
            }
            for (AnalysisFinding.TargetEntry te : f.getAdditionalTargets()) {
                String teSn  = safe(te.samplerName);
                String teVal = normalizeValue(safe(te.currentValue));
                if (!teSn.isBlank() && !teVal.isBlank() && !isDynamicVariable(teVal)) {
                    requestTokens.computeIfAbsent(teSn, k -> new ArrayList<>())
                            .add(new String[]{rawKey, teVal});
                }
            }
        }

        // Pass 2: for each response token, find if any later sampler sends the same value
        // Build: value -> first sampler that has it in response
        Map<String, String> valueToSource = new LinkedHashMap<>();
        for (Map.Entry<String, List<String[]>> entry : responseTokens.entrySet()) {
            for (String[] kv : entry.getValue()) {
                valueToSource.putIfAbsent(kv[1], entry.getKey());
            }
        }
        // Build: value -> list of samplers that send it in a request
        Map<String, List<String>> valueToConsumers = new LinkedHashMap<>();
        for (Map.Entry<String, List<String[]>> entry : requestTokens.entrySet()) {
            for (String[] kv : entry.getValue()) {
                valueToConsumers.computeIfAbsent(kv[1], k -> new ArrayList<>())
                        .add(entry.getKey());
            }
        }
        // Findings-backed maps: source → targets and target → source
        // These correctly handle MISMATCH cases where values differ between
        // response and request, which pure value-equality matching misses.
        Map<String, List<String>> sourceToTargets = new LinkedHashMap<>();
        Map<String, String> targetToSource = new LinkedHashMap<>();
        // Rolling-token sources: findings whose target is vague ("Any downstream sampler")
        // — token changes every execution, no exact downstream value match possible
        Set<String> rollingTokenSources = new LinkedHashSet<>();
        for (AnalysisFinding f : findings) {
            String src = safe(f.getSourceSamplerName());
            String tgt = safe(f.getTargetSamplerName());
            if (!src.isBlank() && !tgt.isBlank()
                    && !tgt.equals("Any downstream sampler using this value")) {
                sourceToTargets.computeIfAbsent(src, k -> new ArrayList<>()).add(tgt);
                targetToSource.putIfAbsent(tgt, src);
            } else if (!src.isBlank() && tgt.equals("Any downstream sampler using this value")) {
                rollingTokenSources.add(src);
            }
            for (AnalysisFinding.TargetEntry te : f.getAdditionalTargets()) {
                if (!safe(te.samplerName).isBlank()) {
                    sourceToTargets.computeIfAbsent(src, k -> new ArrayList<>()).add(te.samplerName);
                    targetToSource.putIfAbsent(te.samplerName, src);
                }
            }
        }
        // Also keep key-level lookup for precise per-key source attribution
        Map<String, String> findingSource = new LinkedHashMap<>();
        for (AnalysisFinding f : findings) {
            String ck = canonKey(f.getKey());
            String src = f.getSourceSamplerName();
            if (src != null && !src.isBlank()) {
                findingSource.putIfAbsent(f.getTargetSamplerName() + "::" + ck, src);
                for (AnalysisFinding.TargetEntry te : f.getAdditionalTargets()) {
                    findingSource.putIfAbsent(te.samplerName + "::" + ck, src);
                }
            }
        }

        // Build: "sourceSamplerName::canonKey" -> confirmed extracted value (from findings)
        // Used to display the correct finding-backed value in EXTRACT annotations
        // instead of whichever candidate extractCandidatesFromResponse() happens to return first.
        Map<String, String> sourceConfirmedKeyValue = new LinkedHashMap<>();
        for (AnalysisFinding f : findings) {
            String src = safe(f.getSourceSamplerName());
            String ev  = safe(f.getExtractedValue());
            String ck  = canonKey(f.getKey());
            if (!src.isBlank() && !ev.isBlank()) {
                sourceConfirmedKeyValue.putIfAbsent(src + "::" + ck, ev);
            }
        }

        StringBuilder sb = new StringBuilder();
        sb.append("=== TOKEN FLOW SUMMARY ===\n");
        sb.append("Shows every token found in responses and requests, and how they relate.\n\n");

        for (SamplerInfo sampler : uniqueSamplers) {
            List<String[]> respToks = responseTokens.get(sampler.getName());
            List<String[]> reqToks  = requestTokens.get(sampler.getName());
            if (respToks == null && reqToks == null) continue;

            // Build the lines for this sampler first; only print the sampler header
            // if there is at least one actionable (consumed or hardcoded request) line.
            StringBuilder samplerLines = new StringBuilder();

            if (respToks != null) {
                // Deduplicate by value; skip NOT-consumed entries (they add noise, not action)
                Set<String> seenVals = new LinkedHashSet<>();
                // Track which canon keys have already been annotated as "EXTRACT here"
                // so multiple candidates with the same key don't produce duplicate lines.
                Set<String> annotatedCanonKeys = new LinkedHashSet<>();
                for (String[] kv : respToks) {
                    if (!seenVals.add(kv[1])) continue;
                    List<String> findingTargets = sourceToTargets.get(sampler.getName());
                    List<String> exactConsumers = valueToConsumers.get(kv[1]);
                    String ck = canonKey(kv[0]);
                    if (findingTargets != null && !findingTargets.isEmpty()) {
                        if (annotatedCanonKeys.add(ck)) {
                            // Use the finding-backed extracted value for accurate display;
                            // fall back to the candidate value if no confirmed value is available.
                            String confirmedVal = sourceConfirmedKeyValue.get(sampler.getName() + "::" + ck);
                            String displayVal = confirmedVal != null ? confirmedVal : kv[1];
                            samplerLines.append("  RESPONSE gives  ").append(kv[0]).append(" = ").append(abbrev(displayVal))
                              .append("  →  EXTRACT here, consumed by: ")
                              .append(String.join(", ", findingTargets)).append("\n");
                        }
                    } else if (exactConsumers != null && !exactConsumers.isEmpty()) {
                        // Filter out consumers already backed by a different confirmed source
                        List<String> filteredConsumers = new ArrayList<>();
                        for (String fc : exactConsumers) {
                            String fcSrc = targetToSource.get(fc);
                            if (fcSrc == null || fcSrc.equals(sampler.getName())) {
                                filteredConsumers.add(fc);
                            }
                        }
                        if (!filteredConsumers.isEmpty()) {
                            samplerLines.append("  RESPONSE gives  ").append(kv[0]).append(" = ").append(abbrev(kv[1]))
                              .append("  →  consumed by: ").append(String.join(", ", filteredConsumers)).append("\n");
                        }
                        // else: consumed but claimed by another source — skip silently
                    } else if (rollingTokenSources.contains(sampler.getName())) {
                        // Rolling token: changes every execution, no exact downstream match possible.
                        // The finding already explains why extraction is needed.
                        samplerLines.append("  RESPONSE gives  ").append(kv[0]).append(" = ").append(abbrev(kv[1]))
                          .append("  →  EXTRACT here (rolling token — refreshed each page, consumed by downstream requests)\n");
                    }
                    // else: NOT consumed — skip from TOKEN FLOW (shown in TOKEN LIFECYCLE only)
                }
            }

            if (reqToks != null) {
                Set<String> seenVals = new LinkedHashSet<>();
                for (String[] kv : reqToks) {
                    if (!seenVals.add(kv[1])) continue;
                    if (isDynamicVariable(kv[1])) {
                        samplerLines.append("  REQUEST  sends  ").append(kv[0]).append(" = ").append(kv[1])
                          .append("  ✓ already parameterized\n");
                    } else {
                        String exactSource = valueToSource.get(kv[1]);
                        // Key-level finding lookup is more precise than sampler-level
                        // when a sampler sends multiple different tokens
                        String fSrc = findingSource.get(sampler.getName() + "::" + canonKey(kv[0]));
                        String resolvedSrc = fSrc != null ? fSrc : exactSource;
                        if (resolvedSrc != null) {
                            samplerLines.append("  REQUEST  sends  ").append(kv[0]).append(" = ").append(abbrev(kv[1]))
                              .append("  ← hardcoded — must be REPLACED (extract from: ")
                              .append(resolvedSrc).append(")\n");
                        } else {
                            samplerLines.append("  REQUEST  sends  ").append(kv[0]).append(" = ").append(abbrev(kv[1]))
                              .append("  ← hardcoded (source not found in recording)\n");
                        }
                    }
                }
            }

            // Only print this sampler's section if there is at least one actionable line
            if (samplerLines.length() > 0) {
                sb.append(sampler.getName()).append("\n");
                sb.append(samplerLines);
                sb.append("\n");
            }
        }
        return sb.toString();
    }

    /**
     * Produces a TOKEN LIFECYCLE SUMMARY grouped by field name.
     * For each token/id key shows every sampler that generates or consumes it,
     * annotated with EXTRACT / REPLACE hints derived from confirmed findings.
     */
    public String buildTokenLifecycleSummary(List<SamplerInfo> samplers,
                                             List<AnalysisFinding> findings) {
        // Deduplicate sampler list by name (RuntimeSamplerStore accumulates across runs)
        List<SamplerInfo> uniqueSamplers = new ArrayList<>();
        Set<String> seenSamplerNamesLC = new LinkedHashSet<>();
        for (SamplerInfo s : samplers) {
            if (seenSamplerNamesLC.add(s.getName())) uniqueSamplers.add(s);
        }

        // ── Step 1: collect response & request tokens per sampler (same logic as buildTokenFlowSummary) ──
        Map<String, List<String[]>> responseTokensBySampler = new LinkedHashMap<>();
        Map<String, List<String[]>> requestTokensBySampler  = new LinkedHashMap<>();

        for (SamplerInfo sampler : uniqueSamplers) {
            if (hasUsableResponseData(sampler)) {
                Map<String, Candidate> candidates = extractCandidatesFromResponse(sampler);
                for (Candidate c : candidates.values()) {
                    if (isAutoManagedCookie(c.key)) continue;
                    if (!isTokenLikeRequestKey(c.key) && !hasDynamicKeyHint(c.key)) continue;
                    if (!looksLikeDynamicIdOrToken(c.key, c.value)) continue;
                    responseTokensBySampler.computeIfAbsent(sampler.getName(), k -> new ArrayList<>())
                            .add(new String[]{c.key, c.value});
                }
            }
            Map<String, String> allReq = new LinkedHashMap<>(sampler.getParameters());
            allReq.putAll(sampler.getQueryPairs());
            allReq.putAll(sampler.getBodyPairs());
            String rawReqData = safe(sampler.getRequestData());
            if (!rawReqData.isBlank()) {
                String bodyText = extractBodyFromRequestData(rawReqData);
                bodyText = bodyText.replaceFirst("(?i)^(post|put|patch|delete)\\s+data:\\s*\\R?", "").trim();
                if (!bodyText.isBlank() && !bodyText.contains("{")) {
                    for (String pair : bodyText.split("&")) {
                        if (!pair.contains("=")) continue;
                        String[] kv2 = pair.split("=", 2);
                        try {
                            String k = java.net.URLDecoder.decode(kv2[0].trim(), StandardCharsets.UTF_8);
                            String v = kv2.length > 1 ? java.net.URLDecoder.decode(kv2[1].trim(), StandardCharsets.UTF_8) : "";
                            if (!k.isBlank() && isAcceptableRequestKey(k)) allReq.putIfAbsent(k, v);
                        } catch (Exception ignored) {}
                    }
                }
            }
            for (Map.Entry<String, String> e : allReq.entrySet()) {
                String rawKey = e.getKey();
                if (!isAcceptableRequestKey(rawKey)) continue;
                String ck = canonKey(rawKey);
                if (isAutoManagedCookie(ck)) continue;
                String val = normalizeValue(e.getValue());
                if (val.length() < 4 || isDynamicVariable(val)) continue;
                if (!isTokenLikeRequestKey(ck) && !hasDynamicKeyHint(ck)) continue;
                if (!looksLikeDynamicIdOrToken(ck, val)) continue;
                requestTokensBySampler.computeIfAbsent(sampler.getName(), k -> new ArrayList<>())
                        .add(new String[]{rawKey, val});
            }
        }

        // URL path findings: extractCandidatesFromResponse never scans the request URL path,
        // so hardcoded IDs embedded in path segments (e.g. /employees/292) are invisible to
        // the token maps above. Inject them here from confirmed/possible findings.
        for (AnalysisFinding f : findings) {
            if (!"URL Path".equalsIgnoreCase(safe(f.getTargetLocation()))) continue;
            String tgt = safe(f.getTargetSamplerName());
            if (tgt.isBlank() || tgt.equals("Any downstream sampler using this value")) continue;
            String rawKey = f.getKey();
            String val = normalizeValue(safe(f.getValue()));
            if (!val.isBlank() && !isDynamicVariable(val)) {
                requestTokensBySampler.computeIfAbsent(tgt, k -> new ArrayList<>())
                        .add(new String[]{rawKey, val});
            }
            for (AnalysisFinding.TargetEntry te : f.getAdditionalTargets()) {
                String teSn  = safe(te.samplerName);
                String teVal = normalizeValue(safe(te.currentValue));
                if (!teSn.isBlank() && !teVal.isBlank() && !isDynamicVariable(teVal)) {
                    requestTokensBySampler.computeIfAbsent(teSn, k -> new ArrayList<>())
                            .add(new String[]{rawKey, teVal});
                }
            }
        }

        // ── Step 2: invert to key → list of (samplerName, value, role) ──
        // role: "response" or "request"
        // Build: key → ordered list of [samplerName, value, role, rawKey]
        Map<String, List<String[]>> keyTimeline = new LinkedHashMap<>();
        for (SamplerInfo sampler : samplers) {
            String sn = sampler.getName();
            List<String[]> respToks = responseTokensBySampler.get(sn);
            if (respToks != null) {
                Set<String> seen = new LinkedHashSet<>();
                for (String[] kv : respToks) {
                    if (!seen.add(kv[0] + "::" + kv[1])) continue;
                    keyTimeline.computeIfAbsent(kv[0], k -> new ArrayList<>())
                               .add(new String[]{sn, kv[1], "response", kv[0]});
                }
            }
            List<String[]> reqToks = requestTokensBySampler.get(sn);
            if (reqToks != null) {
                Set<String> seen = new LinkedHashSet<>();
                for (String[] kv : reqToks) {
                    if (!seen.add(kv[0] + "::" + kv[1])) continue;
                    keyTimeline.computeIfAbsent(canonKey(kv[0]), k -> new ArrayList<>())
                               .add(new String[]{sn, kv[1], "request", kv[0]});
                }
            }
        }

        // ── Step 3: build annotation maps from confirmed findings ──
        // extractSampler: "samplerName::canonKey" → variable name
        // replaceSampler: "samplerName::canonKey" → variable name + mismatch flag
        Map<String, String> extractAt  = new LinkedHashMap<>(); // samplerName::key → varName
        Map<String, String[]> replaceAt = new LinkedHashMap<>(); // samplerName::key → [varName, mismatch]
        Map<String, String> canonToDisplay = new LinkedHashMap<>(); // canonKey → original display name
        // Rolling token keys: canonKey → varName for findings whose downstream target is unknown.
        // Every response that refreshes a rolling token needs its own EXTRACT annotation.
        Map<String, String> rollingTokenKeys = new LinkedHashMap<>(); // canonKey → varName
        for (AnalysisFinding f : findings) {
            String ck = canonKey(f.getKey());
            String varName = "${" + f.getKey() + "}";
            canonToDisplay.putIfAbsent(ck, f.getKey());
            if ("Any downstream sampler using this value".equals(safe(f.getTargetSamplerName()))) {
                rollingTokenKeys.putIfAbsent(ck, varName);
            }
            String srcKey = f.getSourceSamplerName() + "::" + ck;
            extractAt.putIfAbsent(srcKey, varName);
            // Mismatch = source extracted value differs from target current value
            String extractedVal = safe(f.getExtractedValue());
            boolean primaryMismatch = !extractedVal.isEmpty()
                    && !extractedVal.equals(safe(f.getValue()));
            String tgtKey = f.getTargetSamplerName() + "::" + ck;
            replaceAt.putIfAbsent(tgtKey, new String[]{varName, primaryMismatch ? "yes" : "no"});
            for (AnalysisFinding.TargetEntry te : f.getAdditionalTargets()) {
                String teKey = te.samplerName + "::" + ck;
                boolean teMismatch = !extractedVal.isEmpty()
                        && !extractedVal.equals(safe(te.currentValue));
                replaceAt.putIfAbsent(teKey, new String[]{varName, teMismatch ? "yes" : "no"});
            }
        }

        // ── Step 3b: cross-reference extractAt by extracted value ──
        // The response candidate key (e.g. "csrftoken" from a meta tag) may differ from the
        // finding's field name (e.g. "_token" from the request form param). extractAt was keyed
        // under canonKey(finding.getKey()) which may not match the response timeline key.
        // Build a sourceSampler::extractedValue → varName lookup, then scan keyTimeline response
        // entries to add the correct samplerName::timelineKey → varName entries to extractAt.
        Map<String, String> srcValToVarName = new LinkedHashMap<>(); // "samplerName::value" → varName
        for (AnalysisFinding f : findings) {
            String ev = safe(f.getExtractedValue());
            String src = safe(f.getSourceSamplerName());
            // Only for confirmed source→target findings (not rolling-token "Any downstream" ones)
            if (!ev.isBlank() && !src.isBlank()
                    && !"Any downstream sampler using this value".equals(safe(f.getTargetSamplerName()))) {
                srcValToVarName.putIfAbsent(src + "::" + ev, "${" + f.getKey() + "}");
            }
        }
        for (Map.Entry<String, List<String[]>> tlEntry : keyTimeline.entrySet()) {
            String tlKey = tlEntry.getKey();
            for (String[] row : tlEntry.getValue()) {
                if (!"response".equals(row[2])) continue;
                String sn  = row[0];
                String val = row[1];
                String varName = srcValToVarName.get(sn + "::" + val);
                if (varName != null) {
                    extractAt.putIfAbsent(sn + "::" + tlKey, varName);
                }
            }
        }

        // ── Step 4: build value→consumers for "not consumed" detection ──
        Map<String, List<String>> valueToConsumers = new LinkedHashMap<>();
        for (Map.Entry<String, List<String[]>> entry : requestTokensBySampler.entrySet()) {
            for (String[] kv : entry.getValue()) {
                if (!isDynamicVariable(kv[1])) {
                    valueToConsumers.computeIfAbsent(kv[1], k -> new ArrayList<>())
                                    .add(entry.getKey());
                }
            }
        }

        // ── Step 4b: deduplicate keys that share the same values ──
        // If (samplerName, value) appears under multiple keys, keep it only under:
        //   1. The key that has EXTRACT or REPLACE annotations (findings-backed), or
        //   2. The longest key name (most specific), or
        //   3. The first key encountered (stable order)
        // Strategy: sort keys so annotated keys come first, then by length desc.
        // Track globalSeen = (samplerName::value); the first key to claim it wins.
        Set<String> annotatedKeys = new LinkedHashSet<>();
        for (String k : keyTimeline.keySet()) {
            for (String[] row : keyTimeline.get(k)) {
                String annotKey = row[0] + "::" + k;
                if (extractAt.containsKey(annotKey) || replaceAt.containsKey(annotKey)) {
                    annotatedKeys.add(k);
                    break;
                }
            }
        }
        List<String> sortedKeys = new ArrayList<>(keyTimeline.keySet());
        sortedKeys.sort((a, b) -> {
            boolean aAnn = annotatedKeys.contains(a);
            boolean bAnn = annotatedKeys.contains(b);
            if (aAnn != bAnn) return aAnn ? -1 : 1;
            return Integer.compare(b.length(), a.length()); // longer key = more specific
        });
        Set<String> globalSeen = new LinkedHashSet<>(); // "samplerName::value"
        // Rewrite keyTimeline to remove duplicate (sampler, value) entries
        Map<String, List<String[]>> dedupedTimeline = new LinkedHashMap<>();
        for (String k : sortedKeys) {
            List<String[]> rows = keyTimeline.get(k);
            List<String[]> kept = new ArrayList<>();
            for (String[] row : rows) {
                // Strip sub-result suffix (e.g. "045-1" → "045") so parent and sub-results
                // with the same value collapse into a single lifecycle entry.
                // Use \d{1,2} to avoid stripping 3-digit sampler numbers like "-139".
                String baseSamplerName = row[0].replaceAll("-\\d{1,2}$", "");
                String dedupeKey = baseSamplerName + "::" + row[1]; // baseSamplerName::value
                if (globalSeen.add(dedupeKey)) {
                    kept.add(row);
                }
            }
            if (!kept.isEmpty()) dedupedTimeline.put(k, kept);
        }

        // ── Step 5: render ──
        StringBuilder sb = new StringBuilder();
        sb.append("=== TOKEN LIFECYCLE SUMMARY ===\n");
        sb.append("Grouped by field — shows where each token is generated and consumed.\n\n");

        for (String key : sortedKeys) {
            List<String[]> timeline = dedupedTimeline.get(key);
            if (timeline == null || timeline.isEmpty()) continue;

            // Use original display name (e.g. "_token") instead of stripped canon key ("token")
            String displayKey = canonToDisplay.getOrDefault(key, key);
            sb.append(displayKey).append("\n");
            for (String[] row : timeline) {
                String samplerName = row[0];
                String value       = row[1];
                String role        = row[2];

                String method = samplers.stream()
                        .filter(s -> s.getName().equals(samplerName))
                        .map(SamplerInfo::getMethod)
                        .findFirst().orElse("?");

                String methodLabel = String.format("%-4s", method.toUpperCase());
                String nameLabel = samplerName.length() > 35
                        ? samplerName.substring(0, 33) + ".."
                        : String.format("%-35s", samplerName);

                if ("response".equals(role)) {
                    String annotation;
                    String annotKey = samplerName + "::" + key;
                    if (extractAt.containsKey(annotKey)) {
                        // Use the finding-backed variable name (e.g. ${_token}),
                        // but if it canonicalizes to the same key as this lifecycle group
                        // (e.g. ${token} inside the _token group), prefer displayKey for consistency.
                        String storedVar = extractAt.get(annotKey); // e.g. "${_token}" or "${token}"
                        String storedName = storedVar.replaceAll("[\\${}]", ""); // strip ${}
                        String resolvedVarName = canonKey(storedName).equals(key)
                                ? displayKey   // same logical key → use lifecycle group's display name
                                : storedName;  // different key (e.g. csrf_token group, _token finding) → keep finding name
                        annotation = "← EXTRACT into ${" + resolvedVarName + "}";
                    } else if (rollingTokenKeys.containsKey(key)) {
                        // Rolling token: every response refreshes the value; each must be extracted
                        // so the next request can send the latest value.
                        annotation = "← EXTRACT here (rolling token — replace previous ${" + displayKey + "})";
                    } else {
                        List<String> consumers = valueToConsumers.get(value);
                        if (consumers != null && !consumers.isEmpty()) {
                            // Filter out consumers already backed by a confirmed finding
                            // (they appear in replaceAt for this key, meaning another source owns them)
                            List<String> filteredConsumers = new ArrayList<>();
                            for (String fc : consumers) {
                                if (!replaceAt.containsKey(fc + "::" + key)) {
                                    filteredConsumers.add(fc);
                                }
                            }
                            if (!filteredConsumers.isEmpty()) {
                                annotation = "(consumed by: " + String.join(", ", filteredConsumers) + ")";
                            } else {
                                annotation = "(not consumed — no extractor needed)";
                            }
                        } else {
                            annotation = "(not consumed — no extractor needed)";
                        }
                    }
                    sb.append("  ").append(nameLabel).append("  ").append(methodLabel)
                      .append("  gives  ").append(abbrev(value)).append("\n");
                } else {
                    String annotKey = samplerName + "::" + key;
                    if (isDynamicVariable(value)) {
                        sb.append("  ").append(nameLabel).append("  ").append(methodLabel)
                          .append("  sends  ").append(value).append("\n");
                    } else if (replaceAt.containsKey(annotKey)) {
                        sb.append("  ").append(nameLabel).append("  ").append(methodLabel)
                          .append("  sends  ").append(abbrev(value)).append("\n");
                    } else {
                        sb.append("  ").append(nameLabel).append("  ").append(methodLabel)
                          .append("  sends  ").append(abbrev(value)).append("\n");
                    }
                }
            }
            sb.append("\n");
        }

        return sb.toString();
    }

    private String abbrev(String value) {
        if (value == null) return "";
        return value.length() > 16 ? value.substring(0, 12) + "..." : value;
    }

    /**
     * Returns true for session cookies that JMeter's HTTP Cookie Manager
     * handles automatically — these should never appear as correlation findings.
     */
    private boolean isAutoManagedCookie(String canonKey) {
        return canonKey.equals("jsessionid")
                || canonKey.equals("phpsessid")
                || canonKey.equals("aspsessionid")
                || canonKey.equals("asp_net_sessionid")
                || canonKey.equals("session")
                || canonKey.startsWith("jsessionid")
                || canonKey.endsWith("jsessionid")
                || canonKey.endsWith("phpsessid")
                || canonKey.endsWith("aspsessionid")
                || canonKey.endsWith("asp_net_sessionid");
    }

    /**
     * Returns true when two values are plausibly the same type of token (same session, different run).
     * Rejects pairings where one value is radically longer than the other — those are different
     * token types that only matched because their key names share a substring (e.g. "token").
     * Allows up to a 3x length ratio to handle minor encoding differences.
     */
    private boolean isCompatibleValueShape(String a, String b) {
        int la = a.length();
        int lb = b.length();
        if (la == 0 || lb == 0) return false;
        int ratio = la > lb ? la / lb : lb / la;
        return ratio <= 3;
    }

    private boolean looksLikeCookieString(String value) {
        if (value == null || value.length() < 10) {
            return false;
        }
        int semiIdx = value.indexOf("; ");
        if (semiIdx < 0) {
            return false;
        }
        String afterSemi = value.substring(semiIdx + 2);
        return afterSemi.contains("=");
    }

    /**
     * Groups findings that share the same source sampler + field + extracted value
     * into a single finding with multiple targets stored as additionalTargets.
     * This prevents the same extractor suggestion from appearing N times.
     */
    private List<AnalysisFinding> mergeBySource(List<AnalysisFinding> findings) {
        Map<String, AnalysisFinding> grouped = new LinkedHashMap<>();
        List<AnalysisFinding> merged = new ArrayList<>();

        for (AnalysisFinding f : findings) {
            if (f == null) continue; // nulled-out superseded mismatch findings
            String groupKey = safe(f.getSourceSamplerName())
                    + "|" + safe(f.getKey())
                    + "|" + safe(f.getExtractedValue())
                    + "|" + safe(f.getSourceLocation());

            AnalysisFinding primary = grouped.get(groupKey);
            if (primary == null) {
                grouped.put(groupKey, f);
                merged.add(f);
            } else {
                // Fold this finding's target into the primary finding
                AnalysisFinding.TargetEntry extra = new AnalysisFinding.TargetEntry(
                        f.getTargetSamplerName(),
                        f.getTargetLocation(),
                        f.getValue(),
                        f.getTargetOriginalKey()
                );
                primary.addAdditionalTarget(extra);

                // Update the primary suggestion to list all affected samplers
                updateSuggestionTargets(primary);
            }
        }

        return merged;
    }

    /**
     * Rewrites step 2 of the suggestion on a merged finding to list every
     * target sampler that was consolidated under this source.
     */
    private void updateSuggestionTargets(AnalysisFinding primary) {
        List<AnalysisFinding.TargetEntry> extras = primary.getAdditionalTargets();
        if (extras.isEmpty()) {
            return;
        }
        String varName = chooseVariableName(
                primary.getKey(),
                primary.getTargetOriginalKey() != null ? primary.getTargetOriginalKey() : primary.getKey());

        String srcName = safe(primary.getSourceSamplerName());
        String step1;
        if (srcName.isBlank() || srcName.equals("Not strictly proven")) {
            step1 = "1. Capture '" + safe(primary.getExtractedValue())
                    + "' from the nearest prior response into variable ${" + varName + "}.";
        } else {
            step1 = "1. Add extractor (Regex/JSON/Boundary) under '"
                    + srcName
                    + "' to capture '" + safe(primary.getExtractedValue())
                    + "' into variable ${" + varName + "}.";
        }

        StringBuilder sb = new StringBuilder("2. Replace the hardcoded value in each target sampler with ${")
                .append(varName).append("}:\n")
                .append("      - ").append(safe(primary.getTargetSamplerName()));
        for (AnalysisFinding.TargetEntry e : extras) {
            sb.append("\n      - ").append(e.samplerName);
        }
        primary.setSuggestion(step1 + "\n" + sb.toString());
    }

    // ──────────────────────────────────────────────────────────────────────────
    // Inner types
    // ──────────────────────────────────────────────────────────────────────────

    private static final class Candidate {
        final String key;
        final String value;
        final String sourceLocation;
        final String extractorType;
        final String extractorPattern;

        Candidate(String key, String value,
                  String sourceLocation, String extractorType, String extractorPattern) {
            this.key              = key;
            this.value            = value;
            this.sourceLocation   = sourceLocation   != null ? sourceLocation   : "Response Body";
            this.extractorType    = extractorType    != null ? extractorType    : "Regex Extractor";
            this.extractorPattern = extractorPattern != null ? extractorPattern : "";
        }
    }

    private Map<String, String> parseCookieHeader(String cookieHeaderValue) {
    Map<String, String> cookies = new LinkedHashMap<>();

    for (String part : safe(cookieHeaderValue).split(";")) {
        String p = part.trim();
        int eq = p.indexOf('=');

        if (eq <= 0) {
            continue;
        }

        String name = p.substring(0, eq).trim();
        String value = p.substring(eq + 1).trim();

        if (!name.isBlank() && !value.isBlank()) {
            cookies.put(name, value);
        }
    }

    return cookies;
}

    private static final class RequestMatch {
        final boolean found;
        final String  value;
        final String  location;
        final String  originalKey;

        RequestMatch(boolean found, String value, String location, String originalKey) {
            this.found       = found;
            this.value       = value       != null ? value       : "";
            this.location    = location    != null ? location    : "";
            this.originalKey = originalKey != null ? originalKey : "";
        }
    }
}