package com.aditi.aijmeter.util;

import com.aditi.aijmeter.model.ConfidenceLevel;

import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Pattern;

public final class DetectionHeuristics {

    private static final Pattern JMETER_VARIABLE_PATTERN = Pattern.compile("(?s).*\\$\\{[^}]+}.*");
    private static final Pattern JMETER_FUNCTION_PATTERN = Pattern.compile("(?s).*__\\w+\\s*\\(.*");

    private DetectionHeuristics() {
    }

    public static String safe(String value) {
        return value == null ? "" : value;
    }

    public static String canonicalizeKey(String key) {
        String canon = safe(key).trim().toLowerCase(Locale.ROOT)
                .replace("&nbsp;", " ")
                .replace("-", "_")
                .replace(".", "_")
                .replace(" ", "_")
                .replaceAll("[^a-z0-9_]", "")
                .replaceAll("_+", "_");

        if (canon.endsWith("_id")) {
            canon = canon.substring(0, canon.length() - 3) + "id";
        }
        if ("orderno".equals(canon) || "order_no".equals(canon) || "order_number".equals(canon)) {
            return "orderid";
        }
        if ("session_id".equals(canon)) {
            return "sessionid";
        }
        if ("request_id".equals(canon)) {
            return "requestid";
        }
        if ("reference_id".equals(canon)) {
            return "referenceid";
        }
        return canon;
    }

    public static String normalizeValue(String value) {
        String v = safe(value).trim();
        if (v.isBlank()) {
            return "";
        }
        try {
            v = URLDecoder.decode(v, StandardCharsets.UTF_8);
        } catch (Exception ignored) {
        }
        if ((v.startsWith("\"") && v.endsWith("\"")) || (v.startsWith("'") && v.endsWith("'"))) {
            v = v.substring(1, v.length() - 1).trim();
        }
        return v.replace("&nbsp;", " ").trim();
    }

    public static boolean isAlreadyParameterized(String value) {
        String v = normalizeValue(value);
        if (v.isBlank()) {
            return false;
        }
        return JMETER_VARIABLE_PATTERN.matcher(v).matches() || JMETER_FUNCTION_PATTERN.matcher(v).matches();
    }

    public static boolean isIgnorableLiteral(String value) {
        String v = normalizeValue(value).toLowerCase(Locale.ROOT);
        return DetectionRules.IGNORABLE_LITERALS.contains(v);
    }

    public static boolean containsAnyKeyword(String text, Set<String> keywords) {
        String lower = safe(text).toLowerCase(Locale.ROOT);
        for (String keyword : keywords) {
            if (lower.contains(keyword)) {
                return true;
            }
        }
        return false;
    }

    public static boolean isStaticControlKey(String canonicalKey) {
        return DetectionRules.STATIC_CONTROL_KEYS.contains(canonicalKey)
                || containsAnyKeyword(canonicalKey, DetectionRules.STATIC_CONTROL_KEYS);
    }

    public static boolean isLikelyDynamicKey(String canonicalKey) {
        if (canonicalKey.endsWith("id")) {
            return true;
        }
        return containsAnyKeyword(canonicalKey, DetectionRules.DYNAMIC_FLOW_KEYWORDS);
    }

    public static boolean isLikelyUserInputKey(String canonicalKey) {
        // Only match fields that are very likely user input (avoid generic 'id')
        String lower = canonicalKey.toLowerCase(Locale.ROOT);
        if (DetectionRules.USER_INPUT_EXACT_KEYS.contains(lower)) {
            return true;
        }
        // Pattern-based detection for common user input fields
        if (lower.matches(".*(username|user_name|login|email|mail|password|pass|pwd|contact|phone|mobile|account|address|firstname|lastname|fullname|city|country|zipcode|postalcode|dob|customer|profile|search|query|keyword|comment|message|note).*")) {
            return true;
        }
        return false;
    }

    public static boolean looksLikeDynamicValue(String value) {
        String v = normalizeValue(value);
        if (v.isBlank()) {
            return false;
        }
        return DetectionRules.UUID_PATTERN.matcher(v).matches()
                || DetectionRules.JWT_PATTERN.matcher(v).matches()
                || DetectionRules.HEX_TOKEN_PATTERN.matcher(v).matches()
                || DetectionRules.OPAQUE_TOKEN_PATTERN.matcher(v).matches()
                || DetectionRules.HASH_PATTERN.matcher(v).matches()
                || DetectionRules.TIMESTAMP_PATTERN.matcher(v).matches()
                || (DetectionRules.LONG_NUMERIC_PATTERN.matcher(v).matches() && !looksLikeLikelyPhone(v));
    }

    public static boolean looksLikeUserInputValue(String value) {
        String v = normalizeValue(value);
        if (v.isBlank()) {
            return false;
        }
        String lower = v.toLowerCase(Locale.ROOT);
        if (DetectionRules.EMAIL_PATTERN.matcher(v).matches()) {
            return true;
        }
        if (looksLikeLikelyPhone(v)) {
            return true;
        }
        if (DetectionRules.DOB_PATTERN.matcher(v).matches()) {
            return true;
        }
        if (DetectionRules.NAME_PATTERN.matcher(v).matches() && v.contains(" ")) {
            return true;
        }
        if (DetectionRules.ADDRESS_PATTERN.matcher(v).matches() && containsAnyKeyword(lower, Set.of("street", "road", "ave", "apartment", "lane", "city"))) {
            return true;
        }
        if (lower.matches("[a-z][a-z0-9_.-]{3,}")) {
            return true;
        }
        if (lower.matches("[a-z0-9._%+-]{4,}@[a-z0-9.-]+")) {
            return true;
        }
        return v.length() >= 4 && v.length() <= 64 && !looksLikeDynamicValue(v) && !DetectionRules.BASE64_LIKE_PATTERN.matcher(v).matches();
    }

    public static ConfidenceLevel confidenceFromScore(int score) {
        if (score >= 80) {
            return ConfidenceLevel.HIGH;
        }
        if (score >= 55) {
            return ConfidenceLevel.MEDIUM;
        }
        return ConfidenceLevel.LOW;
    }

    public static boolean looksLikeLikelyPhone(String value) {
        String v = normalizeValue(value);
        if (!DetectionRules.PHONE_PATTERN.matcher(v).matches()) {
            return false;
        }
        String digits = v.replaceAll("\\D", "");
        return digits.length() >= 8 && digits.length() <= 15;
    }

    public static String suggestedVariableName(String key, String fallbackPrefix) {
        String candidate = safe(key).trim().replaceAll("[^a-zA-Z0-9_]", "_").replaceAll("_+", "_");
        if (candidate.isBlank()) {
            candidate = fallbackPrefix;
        }
        if (Character.isDigit(candidate.charAt(0))) {
            candidate = fallbackPrefix + "_" + candidate;
        }
        return candidate;
    }
}
