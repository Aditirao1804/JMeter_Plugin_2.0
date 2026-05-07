package com.aditi.aijmeter.util;

import java.util.Set;
import java.util.regex.Pattern;

public final class DetectionRules {

    private DetectionRules() {
    }

    public static final Set<String> STATIC_CONTROL_KEYS = Set.of(
            "page", "size", "sort", "status", "type", "mode", "limit", "offset", "direction",
            "lang", "locale", "version", "format", "submitted", "confirmed", "enabled", "selected",
            "checked", "flag", "active", "include", "expand",
            // API metadata/filter keys
            "attributename", "entityname", "matchbyfield", "matchbyvalue",
            // UI route/screen selectors
            "screen", "tab", "view", "panel", "section",
            // Google Analytics / telemetry — Rule (e) system instrumentation
            "ct", "opi", "zx", "atyp", "bb", "ei", "aqid", "im", "frm", "bt",
            "seq", "fin", "sop", "ssb", "fcmp", "fcmpv2", "has_segmentio",
            "refquery", "refdomain", "authuser", "pvt", "requesttype",
            "hostname", "publisher", "writekey", "projectid",
            // App enum selections — Rule (d)/(n) constant selections
            "shippingoption", "shippingmethod", "paymentmethod", "paymentoption",
            "cms", "platform",
            // Product catalog constants — static, not user-variable
            "sku", "brand", "currency", "availability", "producttype", "itemtype"
    );

    public static final Set<String> IGNORE_KEYWORDS = Set.of(
            "meta", "debug", "trace", "telemetry", "listener"
    );

    public static final Set<String> USER_INPUT_KEYWORDS = Set.of(
            "user", "username", "login", "password", "pass", "pwd",
            "email", "mail", "phone", "mobile", "contact",
            "name", "first", "last", "full", "address", "street", "city", "state", "country",
            "zip", "postal", "pin", "dob", "birth", "gender",
            "customer", "account", "profile", "card", "payment", "billing", "shipping",
            "expiry", "exp", "cvv", "securitycode",
            "search", "query", "keyword", "comment", "message", "note"
    );

    public static final Set<String> DYNAMIC_FLOW_KEYWORDS = Set.of(
            "id", "token", "session", "jsession", "csrf", "auth", "nonce",
            "request", "trace", "correlation", "reference", "ref", "txn", "transaction",
            "order", "booking", "invoice", "cart", "checkout", "entity", "guid", "uuid"
    );

    public static final Set<String> USER_INPUT_EXACT_KEYS = Set.of(
            "username", "password", "email", "phone", "firstname", "lastname",
            "fullname", "address", "city", "country", "zipcode", "postalcode",
            "dob", "accountnumber", "customername", "customeremail", "customerphone",
            "expirydate", "expdate", "billcountry", "billzip", "billstate", "billcity",
            // Payment card fields
            "cardnumber", "cardholdername", "cardcode", "cvv", "cvc",
            "expiremonth", "expireyear", "expirymonth", "expiryyear",
            // Common registration fields
            "company", "organisation", "organization", "gender", "confirmpassword"
    );

    public static final Pattern UUID_PATTERN = Pattern.compile("(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$");
    public static final Pattern JWT_PATTERN = Pattern.compile("^[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+$");
    public static final Pattern HEX_TOKEN_PATTERN = Pattern.compile("(?i)^[0-9a-f]{24,}$");
    public static final Pattern OPAQUE_TOKEN_PATTERN = Pattern.compile("^[A-Za-z0-9_-]{16,}$");
    public static final Pattern LONG_NUMERIC_PATTERN = Pattern.compile("^\\d{5,}$");
    public static final Pattern TIMESTAMP_PATTERN = Pattern.compile("^(?:\\d{10,13}|\\d{4}-\\d{2}-\\d{2}(?:[T ][0-9:.+-Z]*)?)$");
    public static final Pattern HASH_PATTERN = Pattern.compile("(?i)^[a-f0-9]{32,128}$");
    public static final Pattern BASE64_LIKE_PATTERN = Pattern.compile("^[A-Za-z0-9+/=]{20,}$");
    public static final Pattern EMAIL_PATTERN = Pattern.compile("^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\\.[A-Za-z]{2,}$");
    public static final Pattern PHONE_PATTERN = Pattern.compile("^\\+?[0-9][0-9()\\- ]{7,}$");
    public static final Pattern DOB_PATTERN = Pattern.compile("^(?:\\d{4}-\\d{2}-\\d{2}|\\d{2}/\\d{2}/\\d{4}|\\d{2}-\\d{2}-\\d{4})$");
    public static final Pattern NAME_PATTERN = Pattern.compile("^[A-Za-z][A-Za-z '.-]{1,80}$");
    public static final Pattern ADDRESS_PATTERN = Pattern.compile("^[A-Za-z0-9 .,#'/-]{6,120}$");

    public static final Set<String> IGNORABLE_LITERALS = Set.of(
            "", "null", "true", "false", "yes", "no", "0", "1", "asc", "desc",
            "page", "size", "sort", "status", "type", "mode", "default", "none", "all",
            // Common static enum values that look like user input but are not
            "unknown", "inline-share-buttons", "beacon"
    );
}