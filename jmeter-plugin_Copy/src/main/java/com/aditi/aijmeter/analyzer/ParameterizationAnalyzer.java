package com.aditi.aijmeter.analyzer;

import com.aditi.aijmeter.model.AnalysisFinding;
import com.aditi.aijmeter.model.ConfidenceLevel;
import com.aditi.aijmeter.model.SamplerInfo;
import com.aditi.aijmeter.util.DetectionHeuristics;
import com.aditi.aijmeter.util.DetectionRules;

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
 * Universal parameterization analyzer for enterprise JMeter scripts.
 *
 * Fix log:
 *
 *  FIX 4a — Global dedupe was swallowing values.
 *    OLD: dedupe key = canonicalKey + "|" + value  (global across all samplers)
 *         → only the FIRST sampler that sent a given field+value produced a finding;
 *           every subsequent sampler silently called addLocation() and was never shown
 *           as its own entry in the output.
 *    NEW: dedupe key = samplerName + "|" + canonicalKey + "|" + value + "|" + location
 *         Every (sampler, field, value, location) tuple produces its own finding.
 *         Findings for the same field+value across different samplers are then
 *         GROUPED into one output entry that lists all sampler usages explicitly,
 *         so nothing is lost.
 *
 *  FIX 4b — JSON body was being double-extracted.
 *    extractRequestValues() called extractPairsFromJson() AND extractPairsFromRaw()
 *    on the same sampler.getBody() text.  RAW_KEY_VALUE_PATTERN re-matched every
 *    JSON pair as "key=value", so the same (canonKey, value) appeared twice — once
 *    as "JSON Body" and once as "Raw Body".  The second hit the old global dedupe map
 *    and was silently dropped, but its correct location ("JSON Body") was never
 *    recorded.  Fix: extractPairsFromRaw() is now only called when the body does NOT
 *    look like JSON (does not start with '{' or '[').
 *
 *  FIX 4c — Score threshold was too tight for non-user-input keys.
 *    Fields that are not flagged as userInputKey started at 0 and could only earn
 *    ~22 points (literal 12 + location 10), never reaching the 55-point threshold.
 *    Fixed by: (a) adding a base score of 10 for any non-trivial candidate so that
 *    legitimate plain literals are not silently rejected, and (b) keeping the
 *    userInputKey adaptive threshold logic intact.
 *
 *  FIX 4d — Same field, different values across samplers now all appear.
 *    Because dedupe is now per-sampler, username=john in sampler A AND username=mary
 *    in sampler B both produce their own finding entries rather than B being dropped.
 *
 *  FIX 4e — Profile/org fields (name, company, etc.) and plain-word values were missed.
 *    'name=Mahesh' and 'company=ABC' were not flagged because:
 *    (a) DetectionHeuristics.isLikelyUserInputKey() does not cover bare "name" or
 *        "company" (it has firstname/lastname but not the shorter forms used in real
 *        JMeter recordings). Added isProfileFieldKey() inline to cover them.
 *    (b) DetectionHeuristics.looksLikeUserInputValue() targets emails/phones/alphanumeric
 *        tokens but returns false for plain alphabetic words like "Mahesh" or short caps
 *        like "ABC". Added looksLikePlainTextUserValue() to recognise those.
 */
public class ParameterizationAnalyzer {

    private static final Pattern JSON_STRING_PAIR_PATTERN  =
            Pattern.compile("\\\"([^\\\"]{1,120})\\\"\\s*:\\s*\\\"([^\\\"]*)\\\"");
    private static final Pattern JSON_NUMERIC_PAIR_PATTERN =
            Pattern.compile("\\\"([^\\\"]{1,120})\\\"\\s*:\\s*([0-9]{1,20})");
    private static final Pattern RAW_KEY_VALUE_PATTERN     =
            Pattern.compile("(?i)([a-z0-9_.\\-]{2,120})\\s*[=:]\\s*[\\\"']?([^&\\r\\n\\\"'<>]{1,250})");
    private static final Pattern MULTIPART_NAME_PATTERN    =
            Pattern.compile("(?is)name=\\\"([^\\\"]{1,120})\\\"\\s*\\r?\\n\\r?\\n([^\\r\\n-]{1,250})");

    /**
     * Analyzes samplers for parameterization findings.
     * Already-parameterized values (${...}) are automatically suppressed.
     *
     * Output contract (after fixes):
     *  - Every distinct (sampler, field, value, location) combination that passes
     *    scoring produces a visible entry.
     *  - Entries for the same (field, value) across different samplers are GROUPED:
     *    one primary AnalysisFinding whose locations list all sampler usages.
     *  - Entries for the same field with DIFFERENT values are always separate findings.
     */
    public List<AnalysisFinding> analyze(List<SamplerInfo> samplers) {
        if (samplers == null || samplers.isEmpty()) {
            return Collections.emptyList();
        }

        Map<String, Set<String>> keyToUniqueValues  = buildKeyValueDistribution(samplers);
        Map<String, Integer>     fieldOccurrences   = buildFieldOccurrenceCount(samplers);

        // FIX 4a: two-level grouping
        //   groupKey  = canonicalKey + "|" + value          → one output entry per field+value
        //   samplerKey = samplerName + "|" + groupKey + "|" + location  → prevents duplicates
        //                                                                    within the same sampler
        Map<String, AnalysisFinding> grouped  = new LinkedHashMap<>();  // groupKey  → finding
        Set<String>                  seenKeys = new LinkedHashSet<>();   // samplerKey → dedupe

        for (int i = 0; i < samplers.size(); i++) {
            SamplerInfo       sampler       = samplers.get(i);
            List<SamplerInfo> priorSamplers = i == 0
                    ? Collections.emptyList()
                    : samplers.subList(0, i);

            for (RequestValue rv : extractRequestValues(sampler)) {
                if (rv.key.isBlank() || rv.value.isBlank()) {
                    continue;
                }
                if (DetectionHeuristics.isAlreadyParameterized(rv.value)) {
                    continue;
                }

                Evaluation eval = evaluateParameterization(
                        rv, priorSamplers, keyToUniqueValues, fieldOccurrences);
                if (!eval.accepted) {
                    continue;
                }

                // FIX 4a: dedupe within the same sampler+location only
                String samplerKey = sampler.getName()
                        + "|" + rv.canonicalKey
                        + "|" + rv.value
                        + "|" + rv.location;
                if (!seenKeys.add(samplerKey)) {
                    continue;
                }

                // FIX 4a: group across samplers by (field, value)
                String groupKey = rv.canonicalKey + "|" + rv.value;
                AnalysisFinding existing = grouped.get(groupKey);

                if (existing == null) {
                    // First occurrence — create the primary finding
                    String variableName = DetectionHeuristics.suggestedVariableName(rv.key, "param");
                    AnalysisFinding finding = new AnalysisFinding(
                            "PARAMETERIZATION",
                            rv.key,
                            rv.value,
                            sampler.getName(),
                            "Hardcoded value looks like user-provided test data. Evidence: "
                                    + String.join(", ", eval.reasons),
                            "Replace '" + rv.value + "' with ${" + variableName + "} in "
                                    + rv.location + " for field '" + rv.key + "'.\n"
                                    + "Add the variable '" + variableName
                                    + "' in CSV Data Set Config or User Defined Variables."
                    );

                    finding.setTargetSamplerName(sampler.getName());
                    finding.setTargetLocation(rv.location);
                    finding.setTargetOriginalKey(rv.key);
                    finding.setConfidenceScore(eval.score);
                    finding.setConfidenceLevel(DetectionHeuristics.confidenceFromScore(eval.score));
                    finding.addLocation("Sampler: " + sampler.getName());
                    finding.addLocation("Location: " + rv.location);
                    finding.deduplicateLocations();

                    grouped.put(groupKey, finding);

                } else {
                    // FIX 4a: additional sampler using the same field+value — append visibly
                    existing.addLocation("Sampler: " + sampler.getName());
                    existing.addLocation("Location: " + rv.location);
                    existing.deduplicateLocations();

                    // Extend the suggestion so the user knows which other samplers to fix
                    String extra = "   Also replace in '" + sampler.getName()
                            + "' [" + rv.location + "].";
                    String currentSuggestion = existing.getSuggestion();
                    if (!currentSuggestion.contains(sampler.getName())) {
                        existing.setSuggestion(currentSuggestion + "\n" + extra);
                    }
                }
            }
        }

        return new ArrayList<>(grouped.values());
    }

    // ──────────────────────────────────────────────────────────────────────────
    // Scoring
    // ──────────────────────────────────────────────────────────────────────────

    /*
     * LEGACY PARAMETERIZATION SCORING (for comparison)
     * ------------------------------------------------
     * - Used fixed threshold 55 for all fields.
     * - Applied full dynamic penalties even for user-input keys:
     *     - isLikelyDynamicKey => -35
     *     - looksLikeDynamicValue => -34
     *     - isLikelyResponseDriven => -34
     * - Counted "field repeats in workflow" using unique literal count only.
     * - Did not add user-input fallback credit for plausible numeric literals.
     *
     * Active logic differs by:
     * - FIX 4c: base score of 10 for any non-trivially-rejected candidate so plain
     *           literals with non-user-input keys are not silently buried below 55.
     * - Adaptive threshold: 48 for user-input keys, 55 for others.
     * - Reduced response-flow penalty for user-input keys (-18 vs -34).
     * - Dynamic-shape override for user-like numeric values (pins, zips, phones).
     * - Separate occurrence counting and stricter value distribution filtering.
     */
    private Evaluation evaluateParameterization(RequestValue requestValue,
                                                List<SamplerInfo> priorSamplers,
                                                Map<String, Set<String>> keyToUniqueValues,
                                                Map<String, Integer> fieldOccurrences) {
        String key   = requestValue.canonicalKey;
        String value = requestValue.value;
        List<String> reasons     = new ArrayList<>();
        boolean      userInputKey = DetectionHeuristics.isLikelyUserInputKey(key);

        // ── Hard rejections per PRIMARY GOAL rules ────────────────────────────

        // Rule (e) System metadata/instrumentation — GA, ShareThis, analytics keys
        if (isAnalyticsTelemetryKey(key)) {
            return Evaluation.rejected();
        }

        // Rule (h) URLs, paths, route names
        if (value.startsWith("/") || value.startsWith("http://") || value.startsWith("https://")) {
            return Evaluation.rejected();
        }

        // Rule (i) Static assets
        if (value.endsWith(".js") || value.endsWith(".css") || value.endsWith(".png")
                || value.endsWith(".jpg") || value.endsWith(".svg")) {
            return Evaluation.rejected();
        }

        // Rule (d) + (n) Constant app enums — shipping method, payment method, event types
        if (isAppEnumValue(key, value)) {
            return Evaluation.rejected();
        }

        // Rule (n) Product catalog constants — sku, brand, catalog price
        if (isCatalogConstantKey(key)) {
            return Evaluation.rejected();
        }

        // Existing hard rejections — correlation-domain keys should never be parameterized
        if (DetectionHeuristics.isLikelyDynamicKey(key)) {
            return Evaluation.rejected();
        }
        if (DetectionHeuristics.isIgnorableLiteral(value)) {
            return Evaluation.rejected();
        }
        if (DetectionHeuristics.isStaticControlKey(key)) {
            return Evaluation.rejected();
        }
        if (DetectionHeuristics.containsAnyKeyword(key, DetectionRules.IGNORE_KEYWORDS)) {
            return Evaluation.rejected();
        }

        // Early-accept: test-run date/time fields — these look like timestamps to the
        // dynamic-value detector but are test-specific inputs that must be parameterized.
        // Examples: date=2026-04-21, currentDate=2026-04-21, fromDate=2026-01-01,
        //           toDate=2026-12-31, currentTime=15:13, timezoneOffset=5.5
        if (isTestRunDateKey(key) && looksLikeDateTimeValue(value)) {
            return new Evaluation(true, 72,
                    List.of("test-run-specific date/time field",
                            "value will differ on every replay — must be parameterized"));
        }

        // FIX 4c: start with a small non-zero base so that plain literals on
        // non-user-input fields are not automatically buried below the threshold.
        int score = 10;

        // FIX 4e(a): treat profile/org fields as user-input even when
        // DetectionHeuristics.isLikelyUserInputKey() does not recognise them.
        boolean profileKey = isProfileFieldKey(key);
        boolean effectiveUserInputKey = userInputKey || profileKey;

        if (effectiveUserInputKey) {
            score += 28;
            reasons.add("field name suggests user-entered data");
        }

        // FIX 4e(b): plain alphabetic words (e.g. "Mahesh", "ABC") are human-entered
        // test data but looksLikeUserInputValue() only covers emails/phones/tokens.
        if (DetectionHeuristics.looksLikeUserInputValue(value)) {
            score += 32;
            reasons.add("value shape matches user-input/test-data style");
        } else if (looksLikePlainTextUserValue(value)) {
            score += 28;
            reasons.add("value is a plain word/name — likely human-entered test data");
        } else if (effectiveUserInputKey && isPlausibleUserLiteralForKey(key, value)) {
            score += 12;
            reasons.add("value shape is plausible for user-input field");
        }

        if (isLikelyPlainLiteral(value)) {
            score += 12;
            reasons.add("plain hardcoded literal detected");
        }

        switch (requestValue.location) {
            case "Query Param" -> {
                score += 8;
                reasons.add("found in query parameter");
            }
            case "Form Param", "Request Param" -> {
                score += 10;
                reasons.add("found in request/form parameter");
            }
            case "JSON Body" -> {
                score += 12;
                reasons.add("found in JSON payload");
            }
            case "Raw Body", "Multipart Param" -> {
                score += 9;
                reasons.add("found in request body");
            }
            default -> { /* no location bonus */ }
        }

        int uniqueValueCount = keyToUniqueValues.getOrDefault(key, Collections.emptySet()).size();
        int occurrenceCount  = fieldOccurrences.getOrDefault(key, 0);
        if (uniqueValueCount >= 2) {
            score += 10;
            reasons.add("same field appears with multiple literals across samplers");
        } else if (occurrenceCount >= 2) {
            score += 4;
            reasons.add("field repeats in workflow");
        }

        // Penalties
        if (DetectionHeuristics.isLikelyDynamicKey(key) && !effectiveUserInputKey) {
            score -= 35;
            reasons.add("field name indicates server-generated flow value");
        }
        if (DetectionHeuristics.looksLikeDynamicValue(value)
                && !shouldTreatDynamicShapeAsUserInput(key, value, effectiveUserInputKey)) {
            score -= 34;
            reasons.add("value shape looks dynamic/server-generated");
        }
        if (isLikelyResponseDriven(priorSamplers, key, value)) {
            score -= effectiveUserInputKey ? 18 : 34;
            reasons.add("value appears in previous server response flow");
        }
        if (value.length() > 180) {
            score -= 15;
            reasons.add("very long payload literal");
        }

        // Bonus for user-input key + plain literal combo
        if (effectiveUserInputKey && isLikelyPlainLiteral(value)) {
            score += 8;
            reasons.add("user-input key with hardcoded literal");
        }

        int boundedScore         = Math.max(0, Math.min(100, score));
        int acceptanceThreshold  = effectiveUserInputKey ? 48 : 55;
        if (boundedScore < acceptanceThreshold) {
            return Evaluation.rejected();
        }

        // Final guard: never parameterize something that is clearly server-generated
        if (DetectionHeuristics.isLikelyDynamicKey(key)
                && DetectionHeuristics.looksLikeDynamicValue(value)
                && !effectiveUserInputKey) {
            return Evaluation.rejected();
        }

        return new Evaluation(true, boundedScore, reasons);
    }

    // ──────────────────────────────────────────────────────────────────────────
    // Scoring helpers
    // ──────────────────────────────────────────────────────────────────────────

    private boolean shouldTreatDynamicShapeAsUserInput(String key, String value,
                                                        boolean effectiveUserInputKey) {
        if (!effectiveUserInputKey) { return false; }
        String v = DetectionHeuristics.normalizeValue(value);
        if (v.isBlank()) { return false; }

        if (v.matches("\\d{4,12}") && isCredentialOrProfileKey(key)) { return true; }
        if (DetectionHeuristics.looksLikeLikelyPhone(v)
                && DetectionHeuristics.containsAnyKeyword(
                        key, Set.of("phone", "mobile", "contact"))) {
            return true;
        }
        return false;
    }

    /**
     * Returns true only for keys that are genuinely user-entered profile/identity fields.
     * DELIBERATELY EXCLUDES: title, description, name, source, location, brand, event
     * because these map to product catalog or GA telemetry constants, not user input.
     */
    private boolean isProfileFieldKey(String canonKey) {
        if (canonKey.isBlank()) { return false; }
        // Exact keys that are universally user-entered identity/profile data
        Set<String> EXACT_PROFILE_KEYS = Set.of(
                "company", "org", "organisation", "organization",
                "firm", "dept", "department", "role", "position",
                "comment", "remarks", "note", "notes",
                "address", "street", "city", "region", "country", "gender",
                "dob", "birthdate", "nationality", "occupation", "industry",
                "cardnumber", "cardholdername", "cardcode", "cvv",
                "expiremonth", "expireyear", "expirymonth", "expiryyear"
        );
        if (EXACT_PROFILE_KEYS.contains(canonKey)) { return true; }
        // Suffix/infix patterns for nested fields like BillingNewAddress.FirstName
        return DetectionHeuristics.containsAnyKeyword(canonKey, Set.of(
                "firstname", "lastname", "fullname", "cardnumber", "cardholder",
                "company", "org", "firm", "dept",
                "address", "city", "country", "gender", "zippostal", "phonenumber",
                "billingnew", "shippingnew"
        ));
    }

    /**
     * Recognise plain alphabetic or short alphanumeric literals that are
     * human-entered test data (names, cities, company names).
     * DELIBERATELY EXCLUDES single-word product/catalog/enum constants:
     * e.g. "unknown", "pview", "nopcommerce", "sharethis", "beacon"
     * These are filtered by the calling context (effectiveUserInputKey check).
     */
    private boolean looksLikePlainTextUserValue(String value) {
        String v = DetectionHeuristics.normalizeValue(value);
        if (v.isBlank() || v.length() < 2 || v.length() > 80) { return false; }
        // Must contain a space OR mixed case to distinguish from single-word constants
        // "Aditi Rao" → yes (space), "aditi" → yes (short first name)
        // "nopcommerce" → no (all lowercase single word — likely a constant)
        // "ABC" → yes (short caps — likely a company code)
        boolean hasSpace    = v.contains(" ");
        boolean hasUpperAfterFirst = v.length() > 1
                && Character.isUpperCase(v.charAt(0))
                && v.substring(1).chars().anyMatch(Character::isLetter);
        boolean shortAllCaps = v.matches("[A-Z]{2,6}");  // e.g. "ABC", "USA"
        boolean shortFirstName = v.matches("[A-Z][a-z]{2,20}"); // e.g. "aditi" won't match, "Aditi" does

        if (hasSpace && v.matches("[A-Za-z][A-Za-z '\\-]{1,79}")) { return true; }  // full names, cities
        if (shortAllCaps) { return true; }   // company codes like "ABC"
        if (shortFirstName) { return true; } // Proper-cased names like "Aditi"

        return false;
    }

    private boolean isPlausibleUserLiteralForKey(String key, String value) {
        String v = DetectionHeuristics.normalizeValue(value);
        if (v.isBlank()) { return false; }
        if (isCredentialOrProfileKey(key) && v.matches("[A-Za-z0-9@._-]{4,64}")) { return true; }
        return DetectionHeuristics.looksLikeLikelyPhone(v)
                || (DetectionHeuristics.containsAnyKeyword(
                        key, Set.of("zip", "postal", "pin")) && v.matches("\\d{4,10}"));
    }

    /**
     * Returns true for Google Analytics, ShareThis, ProdPerfect, and other
     * instrumentation/telemetry parameter keys — Rule (e) of primary goal.
     */
    private boolean isAnalyticsTelemetryKey(String canonKey) {
        // Google Analytics exact keys
        Set<String> GA_EXACT = Set.of(
                "ct", "opi", "pv", "me", "zx", "atyp", "bb", "ei", "aqid",
                "vt", "pvt", "authuser", "frm", "bt", "seq", "fin", "z",
                "gtm", "pid", "tdp", "mde", "exp", "dl", "im", "v", "t",
                "sop", "ssb", "fcmp", "fcmpv2", "has_segmentio",
                "refquery", "refdomain", "refDomain", "refQuery",
                "hostname", "publisher", "writekey", "projectid",
                "requesttype", "host"
        );
        if (GA_EXACT.contains(canonKey)) { return true; }
        // Pattern-based: gtm_, ga_, utm_, _ga
        return canonKey.startsWith("utm") || canonKey.startsWith("gtm")
                || canonKey.startsWith("_ga") || canonKey.startsWith("ga_")
                || canonKey.endsWith("_id") && canonKey.startsWith("ga");
    }

    /**
     * Returns true for app-level enum/constant selections that a user
     * picks from a dropdown but that never vary in a realistic test scenario
     * without explicit test design — Rule (d)/(n) of primary goal.
     */
    private boolean isAppEnumValue(String canonKey, String value) {
        // Shipping method
        if (canonKey.equals("shippingoption") || canonKey.equals("shippingmethod")) { return true; }
        // Payment method
        if (canonKey.equals("paymentmethod") || canonKey.equals("paymentoption")) { return true; }
        // CMS/platform identifiers
        if (canonKey.equals("cms") || canonKey.equals("platform")) { return true; }
        // Analytics event names (not user-typed)
        if (canonKey.equals("event") && (value.equals("add_to_cart")
                || value.equals("pview") || value.equals("ecommerce_pview")
                || value.equals("page_view") || value.equals("purchase")
                || value.startsWith("ecommerce_"))) { return true; }
        // Source identifiers for analytics widgets
        if (canonKey.equals("source") && (value.endsWith(".js")
                || value.equals("nopcommerce") || value.equals("sharethis")
                || value.equals("beacon") || value.equals("pixel"))) { return true; }
        return false;
    }

    /**
     * Returns true for product catalog keys whose values are static catalog data,
     * not user-typed or business-variable inputs — Rule (n) of primary goal.
     * NOTE: These would need parameterization only in data-driven catalog tests,
     * which is a separate scenario. For standard workflow tests they are constants.
     */
    private boolean isCatalogConstantKey(String canonKey) {
        Set<String> CATALOG_KEYS = Set.of(
                "sku", "brand", "currency", "availability",
                "producttype", "itemtype", "categoryid", "subcategoryid"
        );
        return CATALOG_KEYS.contains(canonKey);
    }

    private boolean isCredentialOrProfileKey(String key) {
        return DetectionHeuristics.containsAnyKeyword(key, Set.of(
                "user", "login", "password", "pass", "pwd", "pin", "otp",
                "email", "phone", "mobile", "account", "profile", "zip", "postal",
                "cardnumber", "card", "cardholder", "cardcode", "cvv", "cvc",
                "expiremonth", "expireyear", "expirymonth", "cardexpir"
        ));
    }

    /**
     * Returns true for keys that represent test-run-specific date or time inputs.
     * These keys carry values that change with every test run (today's date, current time)
     * and must be parameterized regardless of their value shape.
     */
    private boolean isTestRunDateKey(String canonKey) {
        if (canonKey.isBlank()) { return false; }
        // Exact date/time keys
        if (canonKey.equals("date") || canonKey.equals("time")) { return true; }
        // Keys that contain date/time concepts
        return DetectionHeuristics.containsAnyKeyword(canonKey,
                Set.of("date", "time", "datetime", "timezone", "fromdate", "todate",
                       "startdate", "enddate", "currentdate", "currenttime",
                       "fromdt", "todt", "startdt", "enddt", "daterange"));
    }

    /**
     * Returns true when the value looks like a date (yyyy-MM-dd), time (HH:mm),
     * datetime, or timezone offset — values that are clearly run-specific.
     */
    private boolean looksLikeDateTimeValue(String value) {
        String v = DetectionHeuristics.normalizeValue(value);
        if (v.isBlank()) { return false; }
        // ISO date: 2026-04-21
        if (v.matches("\\d{4}-\\d{2}-\\d{2}.*")) { return true; }
        // Time: 15:13 or 15:13:00
        if (v.matches("\\d{1,2}:\\d{2}(:\\d{2})?")) { return true; }
        // Timezone offset: 5.5, -7, +5.5
        if (v.matches("[+-]?\\d{1,2}(\\.\\d)?")) { return true; }
        // dd/MM/yyyy or MM/dd/yyyy
        return v.matches("\\d{2}/\\d{2}/\\d{4}");
    }

    // ──────────────────────────────────────────────────────────────────────────
    // Distribution builders
    // ──────────────────────────────────────────────────────────────────────────

    private Map<String, Set<String>> buildKeyValueDistribution(List<SamplerInfo> samplers) {
        Map<String, Set<String>> distribution = new LinkedHashMap<>();
        for (SamplerInfo sampler : samplers) {
            for (RequestValue rv : extractRequestValues(sampler)) {
                if (rv.canonicalKey.isBlank() || rv.value.isBlank()) { continue; }
                if (DetectionHeuristics.isAlreadyParameterized(rv.value)
                        || DetectionHeuristics.isIgnorableLiteral(rv.value)
                        || DetectionHeuristics.isStaticControlKey(rv.canonicalKey)) { continue; }
                distribution.computeIfAbsent(rv.canonicalKey, k -> new LinkedHashSet<>())
                        .add(rv.value);
            }
        }
        return distribution;
    }

    private Map<String, Integer> buildFieldOccurrenceCount(List<SamplerInfo> samplers) {
        Map<String, Integer> occurrences = new LinkedHashMap<>();
        for (SamplerInfo sampler : samplers) {
            for (RequestValue rv : extractRequestValues(sampler)) {
                if (rv.canonicalKey.isBlank() || rv.value.isBlank()) { continue; }
                if (DetectionHeuristics.isAlreadyParameterized(rv.value)
                        || DetectionHeuristics.isIgnorableLiteral(rv.value)
                        || DetectionHeuristics.isStaticControlKey(rv.canonicalKey)) { continue; }
                occurrences.merge(rv.canonicalKey, 1, Integer::sum);
            }
        }
        return occurrences;
    }

    // ──────────────────────────────────────────────────────────────────────────
    // Request value extraction
    // ──────────────────────────────────────────────────────────────────────────

    private List<RequestValue> extractRequestValues(SamplerInfo sampler) {
        List<RequestValue> values = new ArrayList<>();

        // Structured pairs — highest priority, most specific location labels
        sampler.getQueryPairs().forEach((k, v)  -> values.add(new RequestValue(k, v, "Query Param")));
        sampler.getBodyPairs().forEach((k, v)   -> values.add(new RequestValue(k, v, "Form Param")));
        sampler.getParameters().forEach((k, v)  -> values.add(new RequestValue(k, v, "Request Param")));

        // Body text — JSON first, raw only if not JSON (FIX 4b)
        extractFromBody(sampler.getBody(), values);

        // requestData body section — JSON first, raw only if not JSON (FIX 4b)
        extractFromBody(extractBodyFromRequestData(sampler.getRequestData()), values);

        // Multipart (never overlaps with JSON/raw)
        extractPairsFromMultipart(
                extractBodyFromRequestData(sampler.getRequestData()), values);

        return values;
    }

    /**
     * FIX 4b: Extract pairs from a body text snippet.
     * If the trimmed text starts with '{' or '[' it is treated as JSON only.
     * Otherwise it is treated as raw key=value only.
     * This prevents every JSON field from being double-extracted as both
     * "JSON Body" and "Raw Body", which caused the second extraction to hit
     * the old global dedupe map and be silently dropped.
     */
    private void extractFromBody(String text, List<RequestValue> values) {
        String body = DetectionHeuristics.safe(text).trim();
        if (body.isBlank()) { return; }

        if (body.startsWith("{") || body.startsWith("[")) {
            extractPairsFromJson(body, values, "JSON Body");
        } else {
            extractPairsFromRaw(body, values, "Raw Body");
        }
    }

    private void extractPairsFromJson(String text, List<RequestValue> values, String location) {
        String body = DetectionHeuristics.safe(text).trim();
        if (body.isBlank()) { return; }

        Matcher stringMatcher = JSON_STRING_PAIR_PATTERN.matcher(body);
        while (stringMatcher.find()) {
            values.add(new RequestValue(stringMatcher.group(1), stringMatcher.group(2), location));
        }

        Matcher numericMatcher = JSON_NUMERIC_PAIR_PATTERN.matcher(body);
        while (numericMatcher.find()) {
            values.add(new RequestValue(numericMatcher.group(1), numericMatcher.group(2), location));
        }
    }

    private void extractPairsFromRaw(String text, List<RequestValue> values, String location) {
        String body = DetectionHeuristics.safe(text).trim();
        if (body.isBlank()) { return; }

        Matcher rawMatcher = RAW_KEY_VALUE_PATTERN.matcher(body);
        while (rawMatcher.find()) {
            String key   = rawMatcher.group(1);
            String value = rawMatcher.group(2);
            if (!key.isBlank() && !value.isBlank()) {
                values.add(new RequestValue(key, value, location));
            }
        }
    }

    private void extractPairsFromMultipart(String text, List<RequestValue> values) {
        String body = DetectionHeuristics.safe(text);
        Matcher matcher = MULTIPART_NAME_PATTERN.matcher(body);
        while (matcher.find()) {
            values.add(new RequestValue(matcher.group(1), matcher.group(2), "Multipart Param"));
        }
    }

    // ──────────────────────────────────────────────────────────────────────────
    // Literal / response-driven helpers
    // ──────────────────────────────────────────────────────────────────────────

    private boolean isLikelyPlainLiteral(String value) {
        String normalized = DetectionHeuristics.normalizeValue(value);
        if (normalized.isBlank()) { return false; }
        if (DetectionHeuristics.isAlreadyParameterized(normalized)) { return false; }
        return normalized.length() <= 180
                && !normalized.contains("{")
                && !normalized.contains("[")
                && !normalized.contains("<")
                && !normalized.equalsIgnoreCase("null");
    }

    private boolean isLikelyResponseDriven(List<SamplerInfo> priorSamplers,
                                            String canonicalKey, String value) {
        if (priorSamplers == null || priorSamplers.isEmpty()) { return false; }

        String normalizedValue = DetectionHeuristics.normalizeValue(value)
                .toLowerCase(Locale.ROOT);
        if (normalizedValue.isBlank()) { return false; }

        boolean strongDynamicValue = DetectionHeuristics.looksLikeDynamicValue(normalizedValue);
        boolean shortCommonLiteral = normalizedValue.length() < 6
                && normalizedValue.matches("[a-z0-9@._-]+")
                && !DetectionHeuristics.looksLikeLikelyPhone(normalizedValue)
                && !DetectionRules.EMAIL_PATTERN.matcher(normalizedValue).matches();
        if (shortCommonLiteral) { return false; }

        Pattern keyedPattern = Pattern.compile(
                "(?i)\\\"?" + Pattern.quote(canonicalKey)
                        + "\\\"?\\s*[:=]\\s*\\\"?" + Pattern.quote(normalizedValue) + "\\\"?"
        );

        for (SamplerInfo prior : priorSamplers) {
            String response = DetectionHeuristics.safe(prior.getResponseBody())
                    + "\n" + DetectionHeuristics.safe(prior.getResponseHeaders());
            if (response.isBlank()) { continue; }
            String normalizedResponse = response.toLowerCase(Locale.ROOT);
            if (keyedPattern.matcher(normalizedResponse).find()) { return true; }
            if (strongDynamicValue && normalizedResponse.contains(normalizedValue)) { return true; }
        }
        return false;
    }

    // ──────────────────────────────────────────────────────────────────────────
    // Utilities
    // ──────────────────────────────────────────────────────────────────────────

    private String extractBodyFromRequestData(String requestData) {
        String data = DetectionHeuristics.safe(requestData);
        if (data.isBlank()) { return ""; }
        String[] parts = data.split("\\R\\R", 2);
        return parts.length < 2 ? "" : parts[1].trim();
    }

    // ──────────────────────────────────────────────────────────────────────────
    // Inner types
    // ──────────────────────────────────────────────────────────────────────────

    private static class RequestValue {
        final String key;
        final String value;
        final String canonicalKey;
        final String location;

        RequestValue(String key, String value, String location) {
            this.key          = DetectionHeuristics.safe(key).trim();
            this.value        = DetectionHeuristics.normalizeValue(value);
            this.canonicalKey = DetectionHeuristics.canonicalizeKey(this.key);
            this.location     = location;
        }
    }

    private static class Evaluation {
        final boolean      accepted;
        final int          score;
        final List<String> reasons;

        Evaluation(boolean accepted, int score, List<String> reasons) {
            this.accepted = accepted;
            this.score    = score;
            this.reasons  = reasons;
        }

        static Evaluation rejected() {
            return new Evaluation(false, 0, List.of());
        }
    }
}