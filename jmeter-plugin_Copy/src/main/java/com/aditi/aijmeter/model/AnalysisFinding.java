package com.aditi.aijmeter.model;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
// ConfidenceLevel is in the same package — no import needed (same package access)



public class AnalysisFinding {

    private String title;
    private String key;
    private String value;
    private String samplerName;
    private String reason;
    private String suggestion;
    private String extractedValue;
    private ConfidenceLevel confidenceLevel;
    private double confidenceScore;

    // Structured source/target fields for rich output
    private String sourceSamplerName;
    private String sourceLocation;       // e.g. "Response Body (HTML)", "Response Body (JSON)", "Response Header"
    private String targetSamplerName;
    private String targetLocation;       // e.g. "Query Param", "Form Param", "JSON Field", "Path Param"
    private String targetOriginalKey;    // original key name in the downstream request
    private String extractorType;        // e.g. "Regex Extractor", "JSON Extractor", "Boundary Extractor"
    private String extractorPattern;     // the actual extractor expression

    private final List<String> locations = new ArrayList<>();
    private final List<TargetEntry> additionalTargets = new ArrayList<>();

    /**
     * Represents a downstream sampler that reuses the same extracted value.
     * Used when multiple targets are grouped under a single source finding.
     */
    public static class TargetEntry {
        public final String samplerName;
        public final String location;
        public final String currentValue;
        public final String originalKey;

        public TargetEntry(String samplerName, String location, String currentValue, String originalKey) {
            this.samplerName  = samplerName  != null ? samplerName  : "";
            this.location     = location     != null ? location     : "";
            this.currentValue = currentValue != null ? currentValue : "";
            this.originalKey  = originalKey  != null ? originalKey  : "";
        }
    }

    public void addAdditionalTarget(TargetEntry t) {
        if (t != null) additionalTargets.add(t);
    }

    public List<TargetEntry> getAdditionalTargets() {
        return additionalTargets;
    }

    public AnalysisFinding() {
    }

    public AnalysisFinding(String title,
                           String key,
                           String value,
                           String samplerName,
                           String reason,
                           String suggestion) {
        this.title = title;
        this.key = key;
        this.value = value;
        this.samplerName = samplerName;
        this.reason = reason;
        this.suggestion = suggestion;

        if (samplerName != null && !samplerName.isBlank()) {
            locations.add(samplerName);
        }
    }

    public String getTitle() {
        return title;
    }

    public String getKey() {
        return key;
    }

    public String getValue() {
        return value;
    }

    public String getSamplerName() {
        return samplerName;
    }

    public String getReason() {
        return reason;
    }

    public String getSuggestion() {
        return suggestion;
    }

    public List<String> getLocations() {
        return locations;
    }

    public void setTitle(String title) {
        this.title = title;
    }

    public void setKey(String key) {
        this.key = key;
    }

    public void setValue(String value) {
        this.value = value;
    }

    public void setSamplerName(String samplerName) {
        this.samplerName = samplerName;
    }

    public void setReason(String reason) {
        this.reason = reason;
    }

    public void setSuggestion(String suggestion) {
        this.suggestion = suggestion;
    }

    public String getExtractedValue() {
        return extractedValue;
    }

    public void setExtractedValue(String extractedValue) {
        this.extractedValue = extractedValue;
    }

    public ConfidenceLevel getConfidenceLevel() {
        return confidenceLevel;
    }

    public void setConfidenceLevel(ConfidenceLevel confidenceLevel) {
        this.confidenceLevel = confidenceLevel;
    }

    public double getConfidenceScore() {
        return confidenceScore;
    }

    public void setConfidenceScore(double confidenceScore) {
        this.confidenceScore = confidenceScore;
    }

    public String getSourceSamplerName() { return sourceSamplerName; }
    public void setSourceSamplerName(String sourceSamplerName) { this.sourceSamplerName = sourceSamplerName; }

    public String getSourceLocation() { return sourceLocation; }
    public void setSourceLocation(String sourceLocation) { this.sourceLocation = sourceLocation; }

    public String getTargetSamplerName() { return targetSamplerName; }
    public void setTargetSamplerName(String targetSamplerName) { this.targetSamplerName = targetSamplerName; }

    public String getTargetLocation() { return targetLocation; }
    public void setTargetLocation(String targetLocation) { this.targetLocation = targetLocation; }

    public String getTargetOriginalKey() { return targetOriginalKey; }
    public void setTargetOriginalKey(String targetOriginalKey) { this.targetOriginalKey = targetOriginalKey; }

    public String getExtractorType() { return extractorType; }
    public void setExtractorType(String extractorType) { this.extractorType = extractorType; }

    public String getExtractorPattern() { return extractorPattern; }
    public void setExtractorPattern(String extractorPattern) { this.extractorPattern = extractorPattern; }


    public void addLocation(String location) {
        if (location != null && !location.isBlank()) {
            locations.add(location);
        }
    }

    public void deduplicateLocations() {
        Set<String> unique = new LinkedHashSet<>(locations);
        locations.clear();
        locations.addAll(unique);
    }
}