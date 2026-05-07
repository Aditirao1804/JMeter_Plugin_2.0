package com.aditi.aijmeter.analyzer;

import com.aditi.aijmeter.model.AnalysisFinding;
import com.aditi.aijmeter.model.ConfidenceLevel;
import com.aditi.aijmeter.model.SamplerInfo;
import com.aditi.aijmeter.util.DetectionHeuristics;
import com.aditi.aijmeter.util.DetectionRules;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * Universal possible-correlation analyzer.
 *
 * Flags values that LOOK like they should be correlated based on field-name and
 * value-shape evidence, WITHOUT requiring confirmed response-to-request flow data.
 *
 * Use this as a preliminary check alongside the ConfirmedCorrelationAnalyzer.
 */
public class PossibleCorrelationAnalyzer {

    private static final Set<String> HELPER_SAMPLER_WORDS = Set.of(
            "send_result_to_ai", "result_to_ai", "to_ai", "ai_backend",
            "debug", "listener", "report", "metrics", "telemetry"
    );

    private static final Set<String> FLOW_SAMPLER_WORDS = Set.of(
            "confirm", "submit", "place", "checkout", "complete", "review",
            "summary", "track", "result", "details", "view"
    );

    private static final Set<String> UPSTREAM_GENERATOR_WORDS = Set.of(
            "submit", "confirm", "create", "place", "checkout", "login", "new",
            "register", "order", "book", "pay", "authorize", "process"
    );

    public List<AnalysisFinding> analyze(List<SamplerInfo> samplers) {
        if (samplers == null || samplers.isEmpty()) {
            return Collections.emptyList();
        }

        List<AnalysisFinding> findings = new ArrayList<>();
        Set<String> seen = new LinkedHashSet<>();

        for (int i = 0; i < samplers.size(); i++) {
            SamplerInfo sampler = samplers.get(i);
            String samplerName = DetectionHeuristics.safe(sampler.getName());

            if (isHelperSampler(samplerName)) {
                continue;
            }

            for (Map.Entry<String, String> entry : sampler.getAllInputs().entrySet()) {
                String key   = DetectionHeuristics.safe(entry.getKey()).trim();
                String value = DetectionHeuristics.normalizeValue(entry.getValue());

                if (key.isBlank() || value.isBlank()) { continue; }
                if (DetectionHeuristics.isAlreadyParameterized(value)) { continue; }
                if (DetectionHeuristics.isIgnorableLiteral(value)) { continue; }
                if (DetectionHeuristics.isStaticControlKey(DetectionHeuristics.canonicalizeKey(key))) { continue; }
                if (DetectionHeuristics.isLikelyUserInputKey(DetectionHeuristics.canonicalizeKey(key))) { continue; }

                ScoreResult result = scoreCorrelationCandidate(samplers, i, key, value, samplerName);
                if (result.score < 60) { continue; }

                String dedupeKey = samplerName + "|" + key.toLowerCase(Locale.ROOT) + "|" + value;
                if (!seen.add(dedupeKey)) { continue; }

                String varName  = DetectionHeuristics.suggestedVariableName(key, "corrVar");
                String srcHint  = findBestSourceSampler(samplers, i);
                String location = detectUsageLocation(sampler, key);

                AnalysisFinding finding = new AnalysisFinding(
                        "POSSIBLE CORRELATION",
                        key,
                        value,
                        samplerName,
                        "Field '" + key + "' looks like a server-flow value. Evidence: "
                                + String.join(", ", result.reasons),
                        "Replace '" + value + "' with ${" + varName + "} in '"
                                + samplerName + "'.\n"
                                + (srcHint.isBlank() ? "" :
                                   "Add an extractor in '" + srcHint + "' only if this value is returned in a prior response.")
                );

                finding.setTargetSamplerName(samplerName);
                finding.setTargetLocation(location);
                finding.setTargetOriginalKey(key);
                finding.setConfidenceScore(result.score);
                finding.setConfidenceLevel(DetectionHeuristics.confidenceFromScore(result.score));

                finding.addLocation("Usage sampler: " + samplerName);
                if (!srcHint.isBlank()) {
                    finding.addLocation("Possible extractor source: " + srcHint);
                }
                finding.deduplicateLocations();

                findings.add(finding);
            }
        }

        return findings;
    }

    private ScoreResult scoreCorrelationCandidate(List<SamplerInfo> samplers, int index,
                                                  String key, String value,
                                                  String samplerName) {
        String canonKey  = DetectionHeuristics.canonicalizeKey(key);
        String lowerName = samplerName.toLowerCase(Locale.ROOT);
        int score = 0;
        List<String> reasons = new ArrayList<>();

        // Key is a known dynamic-flow field name
        if (DetectionHeuristics.isLikelyDynamicKey(canonKey)) {
            score += 30;
            reasons.add("field name suggests server-generated flow value");
        }

        // Value shape looks like a dynamic system identifier
        if (DetectionHeuristics.looksLikeDynamicValue(value)) {
            score += 28;
            reasons.add("value shape matches dynamic identifier");
        }

        // Sampler sits at a later step in the workflow (confirm/submit/details)
        if (DetectionHeuristics.containsAnyKeyword(lowerName, FLOW_SAMPLER_WORDS)) {
            score += 12;
            reasons.add("used in downstream workflow step");
        }

        // Previous sampler looks like a generator (create/place/login)
        if (index > 0) {
            String prevName = DetectionHeuristics.safe(samplers.get(index - 1).getName())
                    .toLowerCase(Locale.ROOT);
            if (!isHelperSampler(prevName)
                    && DetectionHeuristics.containsAnyKeyword(prevName, UPSTREAM_GENERATOR_WORDS)) {
                score += 15;
                reasons.add("previous sampler may generate this value");
            }
        }

        // Used in a query/path parameter location (high-value for correlation)
        SamplerInfo sampler = samplers.get(index);
        boolean inQuery = sampler.getQueryPairs().containsKey(key);
        if (inQuery) {
            score += 10;
            reasons.add("found in query/URL parameter");
        }

        // Weak evidence if only in request body
        boolean inBody = sampler.getBodyPairs().containsKey(key);
        if (inBody && !inQuery) {
            score -= 5;
        }

        // Catalog-style constant? Hard reject.
        if (looksLikeCatalogCode(value)) {
            return new ScoreResult(-100, List.of("catalog-style constant value"));
        }

        return new ScoreResult(Math.max(0, Math.min(100, score)), reasons);
    }

    private String findBestSourceSampler(List<SamplerInfo> samplers, int currentIndex) {
        if (currentIndex <= 0) { return ""; }

        for (int i = currentIndex - 1; i >= 0; i--) {
            String name = DetectionHeuristics.safe(samplers.get(i).getName());
            if (!isHelperSampler(name) && DetectionHeuristics.containsAnyKeyword(
                    name.toLowerCase(Locale.ROOT), UPSTREAM_GENERATOR_WORDS)) {
                return name;
            }
        }

        for (int i = currentIndex - 1; i >= 0; i--) {
            String name = DetectionHeuristics.safe(samplers.get(i).getName());
            if (!isHelperSampler(name)) {
                return name;
            }
        }

        return "";
    }

    private String detectUsageLocation(SamplerInfo sampler, String key) {
        if (sampler.getQueryPairs().containsKey(key))   { return "Query Param"; }
        if (sampler.getBodyPairs().containsKey(key))    { return "Form Param"; }
        if (sampler.getParameters().containsKey(key))   { return "Request Param"; }
        return "Request";
    }

    private boolean isHelperSampler(String name) {
        return DetectionHeuristics.containsAnyKeyword(name.toLowerCase(Locale.ROOT), HELPER_SAMPLER_WORDS);
    }

    private boolean looksLikeCatalogCode(String value) {
        String v = value.trim().toUpperCase(Locale.ROOT);
        return v.matches("[A-Z]{2,4}-[A-Z]{2,4}-\\d+")
                || v.matches("[A-Z]{2,4}-\\d{1,5}")
                || v.matches("[A-Z0-9]{2,4}-[A-Z0-9]{2,4}-\\d{1,5}");
    }

    private static class ScoreResult {
        final int score;
        final List<String> reasons;

        ScoreResult(int score, List<String> reasons) {
            this.score   = score;
            this.reasons = reasons;
        }
    }
}
