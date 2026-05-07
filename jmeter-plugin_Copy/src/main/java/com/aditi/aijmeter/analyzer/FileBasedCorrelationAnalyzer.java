package com.aditi.aijmeter.analyzer;

import com.aditi.aijmeter.model.AnalysisFinding;
import com.aditi.aijmeter.model.SamplerInfo;
import com.aditi.aijmeter.service.SavedResultSamplerLoader;

import java.io.File;
import java.util.List;
import java.util.Set;

public class FileBasedCorrelationAnalyzer {

    private final SavedResultSamplerLoader fileLoader = new SavedResultSamplerLoader();

    private final ConfirmedCorrelationAnalyzer confirmedCorrelationAnalyzer =
            new ConfirmedCorrelationAnalyzer();

    public AnalysisResult analyze(File file) throws Exception {

        SavedResultSamplerLoader.LoadResult loaded = fileLoader.load(file);

        List<SamplerInfo> samplers = loaded.getSamplers();
        Set<String> alreadyExtracted = loaded.getAlreadyExtractedVars();

        List<AnalysisFinding> confirmedFindings =
                confirmedCorrelationAnalyzer.analyze(samplers);

        return new AnalysisResult(
                samplers,
                confirmedFindings,
                confirmedFindings,
                List.of(),
                alreadyExtracted,
                loaded.getFormat().name(),
                loaded.getNotes()
        );
    }

    public static class AnalysisResult {

        private final List<SamplerInfo> samplers;
        private final List<AnalysisFinding> findings;
        private final List<AnalysisFinding> correlationFindings;
        private final List<AnalysisFinding> parameterizationFindings;
        private final Set<String> alreadyExtractedVars;
        private final String format;
        private final List<String> notes;

        public AnalysisResult(List<SamplerInfo> samplers,
                              List<AnalysisFinding> findings,
                              List<AnalysisFinding> correlationFindings,
                              List<AnalysisFinding> parameterizationFindings,
                              Set<String> alreadyExtractedVars,
                              String format,
                              List<String> notes) {

            this.samplers = samplers;
            this.findings = findings;
            this.correlationFindings = correlationFindings;
            this.parameterizationFindings = parameterizationFindings;
            this.alreadyExtractedVars = alreadyExtractedVars;
            this.format = format;
            this.notes = notes;
        }

        public List<SamplerInfo> getSamplers() {
            return samplers;
        }

        public List<AnalysisFinding> getFindings() {
            return findings;
        }

        public List<AnalysisFinding> getCorrelationFindings() {
            return correlationFindings;
        }

        public List<AnalysisFinding> getParameterizationFindings() {
            return parameterizationFindings;
        }

        public Set<String> getAlreadyExtractedVars() {
            return alreadyExtractedVars;
        }

        public String getFormat() {
            return format;
        }

        public List<String> getNotes() {
            return notes;
        }
    }
}