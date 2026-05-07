package com.aditi.aijmeter.service;

import com.aditi.aijmeter.model.AnalysisFinding;

import java.io.BufferedWriter;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardOpenOption;
import java.time.Instant;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * Persists compact dynamic-value records so users can avoid large JTL storage.
 */
public class DynamicValueStore {

    private static final Set<String> STORABLE_TITLES = Set.of(
            "CONFIRMED_CORRELATION",
            "ALREADY_HANDLED",
            "POSSIBLE CORRELATION"
    );

    private static final String STORE_DIR = ".ai-jmeter";
    private static final String STORE_FILE = "dynamic-values.ndjson";

    /**
     * Reads the ndjson store and returns a set of canonical key names
     * that were written in previous runs (i.e. already handled findings).
     * Keys are returned in lowercase for case-insensitive matching.
     */
    public Set<String> loadHandledKeys(String customPath) throws IOException {
        Path path = resolveStorePath(customPath);
        Set<String> keys = new LinkedHashSet<>();
        if (!Files.exists(path)) {
            return keys;
        }
        for (String line : Files.readAllLines(path, StandardCharsets.UTF_8)) {
            line = line.trim();
            if (line.isBlank() || !line.startsWith("{")) {
                continue;
            }
            String key = extractJsonField(line, "key");
            if (!key.isBlank()) {
                keys.add(key.toLowerCase(Locale.ROOT));
            }
        }
        return keys;
    }

    /**
     * Extracts the string value of a JSON field from a single-line JSON record.
     * Simple parser — no external dependency needed.
     */
    private String extractJsonField(String jsonLine, String fieldName) {
        String search = "\"" + fieldName + "\":\"";
        int start = jsonLine.indexOf(search);
        if (start < 0) {
            return "";
        }
        start += search.length();
        int end = jsonLine.indexOf("\"", start);
        if (end < 0) {
            return "";
        }
        return jsonLine.substring(start, end);
    }

    public AppendResult appendFindings(List<AnalysisFinding> findings, String sourceMode, String customPath) throws IOException {
        Path path = resolveStorePath(customPath);
        Files.createDirectories(path.getParent());

        if (findings == null || findings.isEmpty()) {
            return new AppendResult(path.toAbsolutePath().toString(), 0);
        }

        int written = 0;
        Set<String> batchDedupe = new LinkedHashSet<>();

        try (BufferedWriter writer = Files.newBufferedWriter(
                path,
                StandardCharsets.UTF_8,
                StandardOpenOption.CREATE,
                StandardOpenOption.APPEND
        )) {
            for (AnalysisFinding finding : findings) {
                if (finding == null) {
                    continue;
                }

                String title = safe(finding.getTitle());
                if (!STORABLE_TITLES.contains(title)) {
                    continue;
                }

                String dynamicValue = chooseDynamicValue(finding);
                if (dynamicValue.isBlank()) {
                    continue;
                }

                String dedupeKey = title + "|"
                        + safe(finding.getKey()) + "|"
                        + dynamicValue + "|"
                        + safe(finding.getSourceSamplerName()) + "|"
                        + safe(finding.getTargetSamplerName());
                if (!batchDedupe.add(dedupeKey)) {
                    continue;
                }

                writer.write(toJsonLine(finding, dynamicValue, sourceMode));
                writer.newLine();
                written++;
            }
        }

        return new AppendResult(path.toAbsolutePath().toString(), written);
    }

    private Path resolveStorePath(String customPath) {
        if (customPath != null && !customPath.isBlank()) {
            Path p = Paths.get(customPath);
            if (!p.isAbsolute()) {
                // If relative, resolve from user.dir
                p = Paths.get(System.getProperty("user.dir", ".")).resolve(p);
            }
            return p;
        }
        return defaultStorePath();
    }

    private Path defaultStorePath() {
        String userHome = System.getProperty("user.home", ".");
        return Paths.get(userHome, STORE_DIR, STORE_FILE);
    }

    private String toJsonLine(AnalysisFinding finding, String dynamicValue, String sourceMode) {
        // Only output sampler, key, value
        StringBuilder sb = new StringBuilder(128);
        sb.append('{');
        appendJsonField(sb, "sampler", safe(finding.getSourceSamplerName()));
        appendJsonField(sb, "key", safe(finding.getKey()));
        appendJsonField(sb, "value", dynamicValue);
        sb.append('}');
        return sb.toString();
    }

    private void appendJsonField(StringBuilder sb, String key, String value) {
        if (sb.length() > 1) {
            sb.append(',');
        }
        sb.append('"').append(escapeJson(key)).append('"')
                .append(':')
                .append('"').append(escapeJson(value)).append('"');
    }

    private String chooseDynamicValue(AnalysisFinding finding) {
        String extracted = safe(finding.getExtractedValue()).trim();
        if (!extracted.isBlank()) {
            return extracted;
        }
        return safe(finding.getValue()).trim();
    }

    private String safe(String value) {
        return value == null ? "" : value;
    }

    private String escapeJson(String value) {
        String input = safe(value);
        StringBuilder out = new StringBuilder(input.length() + 16);
        for (int i = 0; i < input.length(); i++) {
            char c = input.charAt(i);
            switch (c) {
                case '\\' -> out.append("\\\\");
                case '"' -> out.append("\\\"");
                case '\n' -> out.append("\\n");
                case '\r' -> out.append("\\r");
                case '\t' -> out.append("\\t");
                default -> {
                    if (c < 0x20) {
                        out.append(' ');
                    } else {
                        out.append(c);
                    }
                }
            }
        }
        return out.toString();
    }

    public static class AppendResult {
        private final String filePath;
        private final int recordsWritten;

        public AppendResult(String filePath, int recordsWritten) {
            this.filePath = filePath;
            this.recordsWritten = recordsWritten;
        }

        public String getFilePath() {
            return filePath;
        }

        public int getRecordsWritten() {
            return recordsWritten;
        }
    }
}