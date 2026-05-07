package com.aditi.aijmeter.util;

import java.util.Locale;

public final class AnalyzerUtils {

    private AnalyzerUtils() {
    }

    public static String clean(String value) {
        return value == null ? "" : value.trim();
    }

    public static String nvl(String value) {
        return value == null ? "" : value;
    }

    public static boolean isVariableReference(String value) {
        if (value == null) {
            return false;
        }
        return value.contains("${") && value.contains("}");
    }

    public static boolean containsAny(String source, String... tokens) {
        if (source == null) {
            return false;
        }
        for (String token : tokens) {
            if (source.contains(token)) {
                return true;
            }
        }
        return false;
    }

    public static boolean isIgnorableLiteral(String value) {
        String v = clean(value).toLowerCase(Locale.ROOT);

        if (v.isEmpty()) return true;
        if ("true".equals(v) || "false".equals(v) || "null".equals(v)) return true;
        if ("on".equals(v) || "off".equals(v)) return true;
        if ("yes".equals(v) || "no".equals(v)) return true;
        if ("submit".equals(v) || "ok".equals(v) || "test".equals(v)) return true;

        return false;
    }

    public static String safeVariableName(String key) {
        String s = clean(key).replaceAll("[^A-Za-z0-9_]", "_");
        if (s.isEmpty()) {
            s = "value";
        }
        if (Character.isDigit(s.charAt(0))) {
            s = "var_" + s;
        }
        return s;
    }

    public static boolean isDynamicKey(String key) {
        String k = clean(key).toLowerCase(Locale.ROOT);
        return containsAny(k,
                "id", "token", "session", "jsession", "csrf", "auth",
                "trx", "txn", "reference", "ref",
                "order", "cart", "basket",
                "guid", "uuid",
                "nonce", "code", "key");
    }

    public static boolean isParameterizableInputKey(String key) {
        String k = clean(key).toLowerCase(Locale.ROOT);
        return containsAny(k,
                "user", "username", "login", "password", "pass", "pwd",
                "email", "mail",
                "first", "firstname", "last", "lastname",
                "name", "fullname",
                "phone", "mobile",
                "city", "state", "country", "zip", "zipcode", "pincode",
                "address", "street",
                "search", "keyword", "query",
                "card", "account", "customer", "dob");
    }

    public static boolean looksDynamicValue(String value) {
        String v = clean(value);

        if (v.isEmpty()) return false;
        if (v.length() < 3) return false;
        if (isVariableReference(v)) return false;

        if (v.matches("(?i)[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")) {
            return true;
        }

        if (v.matches("\\d{4,}")) {
            return true;
        }

        if (v.matches("(?i)[0-9a-f]{12,}")) {
            return true;
        }

        if (v.matches("[A-Za-z0-9_\\-]{12,}")) {
            return true;
        }

        if (v.matches("\\d{4}-\\d{2}-\\d{2}.*") || v.matches("\\d{10,13}")) {
            return true;
        }

        return false;
    }
}