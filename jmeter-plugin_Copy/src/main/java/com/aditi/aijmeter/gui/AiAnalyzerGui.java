package com.aditi.aijmeter.gui;

import com.aditi.aijmeter.analyzer.ConfirmedCorrelationAnalyzer;
import com.aditi.aijmeter.analyzer.FileBasedCorrelationAnalyzer;
import com.aditi.aijmeter.analyzer.ParameterizationAnalyzer;
import com.aditi.aijmeter.element.AiAnalyzerElement;
import com.aditi.aijmeter.model.AnalysisFinding;
import com.aditi.aijmeter.model.SamplerInfo;
import com.aditi.aijmeter.service.RuntimeSamplerStore;
import com.aditi.aijmeter.service.SamplerCollector;
import org.apache.jmeter.samplers.SampleResult;
import org.apache.jmeter.testelement.TestElement;
import org.apache.jmeter.visualizers.gui.AbstractVisualizer;

import javax.swing.*;
import javax.swing.filechooser.FileNameExtensionFilter;
import javax.swing.text.BadLocationException;
import javax.swing.text.DefaultHighlighter;
import javax.swing.text.Highlighter;
import java.awt.*;
import java.io.File;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.util.ArrayList;
import java.util.List;

public class AiAnalyzerGui extends AbstractVisualizer {

    private static final String BUILD_MARKER = "2026-04-23-universal-r3";
    private static String parameterizationOutput = "";
    private static String correlationOutput = "";
    private static String jmxAnalysisOutput = "";
    private static String currentTab = "none";

    private JTextArea outputArea;
    private JButton parameterizationButton;
    private JButton confirmedCorrelationButton;
    private JButton uploadJmxAnalyzeButton;
    private JTextField searchField;
    private JLabel searchStatus;

    private final SamplerCollector samplerCollector = new SamplerCollector();
    private final ParameterizationAnalyzer parameterizationAnalyzer = new ParameterizationAnalyzer();
    private final ConfirmedCorrelationAnalyzer confirmedCorrelationAnalyzer = new ConfirmedCorrelationAnalyzer();
    private final FileBasedCorrelationAnalyzer fileBasedCorrelationAnalyzer = new FileBasedCorrelationAnalyzer();

    public AiAnalyzerGui() {
        init();
    }

    @Override
    public String getStaticLabel() {
        return "AI Analyzer";
    }

    @Override
    public String getLabelResource() {
        return null;
    }

    @Override
    public TestElement createTestElement() {
        AiAnalyzerElement element = new AiAnalyzerElement();
        modifyTestElement(element);
        return element;
    }

    @Override
    public void modifyTestElement(TestElement element) {
        configureTestElement(element);
    }

    @Override
    public void add(SampleResult sample) {
        // Capture runtime data here as a fallback even if AI Correlation Listener is not firing.
        if (sample == null) {
            return;
        }
        try {
            samplerCollector.addRuntimeSample(sample);
            RuntimeSamplerStore.setAll(samplerCollector.getRuntimeSamplers());
        } catch (Exception ignored) {
            // Keep listener resilient; button handlers expose actionable diagnostics.
        }
    }

    @Override
    public void clearData() {
        if (outputArea != null) {
            outputArea.setText("");
        }
        parameterizationOutput = "";
        correlationOutput = "";
        jmxAnalysisOutput = "";
        currentTab = "none";
        RuntimeSamplerStore.clear();
        samplerCollector.clearRuntimeSamplers();
    }

    @Override
    public void clearGui() {
        super.clearGui();
        // Keep analysis output when user navigates between samplers/listeners.
    }

    // ──────────────────────────────────────────────────────────────────────────
    // UI initialisation
    // ──────────────────────────────────────────────────────────────────────────

    private void init() {
        setLayout(new BorderLayout(10, 10));
        setBorder(makeBorder());
        add(makeTitlePanel(), BorderLayout.NORTH);

        JPanel centerPanel = new JPanel(new BorderLayout(10, 10));
        JPanel buttonPanel  = new JPanel(new FlowLayout(FlowLayout.LEFT));

        parameterizationButton     = new JButton("Check Parameterization");
        confirmedCorrelationButton = new JButton("Check Confirmed Correlation");
        uploadJmxAnalyzeButton = new JButton("Upload JMX & Analyze");

        buttonPanel.add(parameterizationButton);
        buttonPanel.add(confirmedCorrelationButton);
        buttonPanel.add(uploadJmxAnalyzeButton);

        // Search bar
        JPanel searchPanel = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 2));
        searchPanel.add(new JLabel("Search:"));
        searchField = new JTextField(28);
        JButton findButton  = new JButton("Find");
        JButton clearButton = new JButton("Clear");
        searchStatus = new JLabel("");
        searchPanel.add(searchField);
        searchPanel.add(findButton);
        searchPanel.add(clearButton);
        searchPanel.add(searchStatus);

        findButton.addActionListener(e -> doSearch());
        clearButton.addActionListener(e -> clearSearch());
        // Also trigger search on Enter in the text field
        searchField.addActionListener(e -> doSearch());

        JPanel topPanel = new JPanel(new BorderLayout());
        topPanel.add(buttonPanel, BorderLayout.NORTH);
        topPanel.add(searchPanel, BorderLayout.SOUTH);

        outputArea = new JTextArea(22, 90);
        outputArea.setEditable(false);
        outputArea.setLineWrap(false);   // horizontal scroll instead of wrapping
        outputArea.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 12));
        outputArea.setTabSize(4);

        JScrollPane scrollPane = new JScrollPane(outputArea,
                JScrollPane.VERTICAL_SCROLLBAR_ALWAYS,
                JScrollPane.HORIZONTAL_SCROLLBAR_AS_NEEDED);
        scrollPane.setPreferredSize(new Dimension(950, 430));

        centerPanel.add(topPanel, BorderLayout.NORTH);
        centerPanel.add(scrollPane, BorderLayout.CENTER);

        // Outer scroll pane so the entire plugin panel scrolls when JMeter window is small
        JScrollPane outerScroll = new JScrollPane(centerPanel,
                JScrollPane.VERTICAL_SCROLLBAR_AS_NEEDED,
                JScrollPane.HORIZONTAL_SCROLLBAR_AS_NEEDED);
        outerScroll.setBorder(null);

        add(outerScroll, BorderLayout.CENTER);

        parameterizationButton.addActionListener(e -> runParameterizationCheck());
        confirmedCorrelationButton.addActionListener(e -> runConfirmedCorrelationCheck());
        uploadJmxAnalyzeButton.addActionListener(e -> runUploadedJmxAnalysis());
    }

    // ──────────────────────────────────────────────────────────────────────────
    // Search helpers
    // ──────────────────────────────────────────────────────────────────────────

    private void doSearch() {
        String query = searchField.getText().trim();
        Highlighter highlighter = outputArea.getHighlighter();
        highlighter.removeAllHighlights();
        if (query.isEmpty()) {
            searchStatus.setText("");
            return;
        }
        String text = outputArea.getText().toLowerCase();
        String lq   = query.toLowerCase();
        int count = 0;
        int firstPos = -1;
        int idx = 0;
        Highlighter.HighlightPainter painter =
                new DefaultHighlighter.DefaultHighlightPainter(new Color(255, 220, 0));
        while ((idx = text.indexOf(lq, idx)) >= 0) {
            try {
                highlighter.addHighlight(idx, idx + query.length(), painter);
                if (firstPos < 0) firstPos = idx;
                count++;
            } catch (BadLocationException ignored) {}
            idx += query.length();
        }
        if (count > 0) {
            searchStatus.setText(count + " match" + (count > 1 ? "es" : ""));
            try { outputArea.scrollRectToVisible(
                    outputArea.modelToView2D(firstPos).getBounds()); } catch (Exception ignored) {}
        } else {
            searchStatus.setText("Not found");
        }
    }

    private void clearSearch() {
        searchField.setText("");
        searchStatus.setText("");
        outputArea.getHighlighter().removeAllHighlights();
    }
    // Handler for Upload JMX & Analyze
    private void runUploadedJmxAnalysis() {
        currentTab = "jmx";
        outputArea.setText("");
        JFileChooser chooser = new JFileChooser();
        chooser.setDialogTitle("Select JMeter file (JMX test plan)");
        chooser.setFileSelectionMode(JFileChooser.FILES_ONLY);
        chooser.setAcceptAllFileFilterUsed(true);
        chooser.addChoosableFileFilter(new FileNameExtensionFilter(
                "JMeter test plan (*.jmx)", "jmx"));
        // chooser.addChoosableFileFilter(new FileNameExtensionFilter(
        //         "JMeter result / View Results Tree (*.jtl, *.xml)", "jtl", "xml"));
        // chooser.setFileFilter(new FileNameExtensionFilter(
        //         "All JMeter files (*.jmx, *.jtl, *.xml)", "jmx", "jtl", "xml"));
        int choice = chooser.showOpenDialog(this);
        if (choice != JFileChooser.APPROVE_OPTION) {
            appendOutput("File selection cancelled.");
            return;
        }
        File jmxFile = chooser.getSelectedFile();
        try {
            FileBasedCorrelationAnalyzer.AnalysisResult result =
                    fileBasedCorrelationAnalyzer.analyze(jmxFile);

            List<SamplerInfo> samplers                   = result.getSamplers();
            List<AnalysisFinding> corrFindings           = result.getCorrelationFindings();
            List<AnalysisFinding> paramFindings          = result.getParameterizationFindings();
            java.util.Set<String> alreadyExtracted       = result.getAlreadyExtractedVars();

            StringBuilder sb = new StringBuilder();
            sb.append("DEBUG: plugin build = ").append(BUILD_MARKER).append("\n");
            sb.append("DEBUG: mode = JMX static analysis (pre-run)\n");
            sb.append("DEBUG: file = ").append(jmxFile.getAbsolutePath()).append("\n");
            sb.append("DEBUG: samplers loaded = ").append(samplers.size()).append("\n");
            sb.append("DEBUG: extractors already in JMX = ").append(alreadyExtracted.size()).append("\n");

            if (!result.getNotes().isEmpty()) {
                sb.append("\nNotes:\n");
                for (String note : result.getNotes()) {
                    sb.append("  - ").append(safe(note)).append("\n");
                }
            }
            sb.append("\n");

            if (samplers.isEmpty()) {
                sb.append("No HTTP samplers found in the uploaded JMX file.\n");
                appendOutput(sb.toString());
                return;
            }

            // Already-handled variables
            if (!alreadyExtracted.isEmpty()) {
                sb.append("── Already Correlated Variables (extractors exist in JMX) ──\n");
                for (String var : alreadyExtracted) {
                    sb.append("  ✓ ${").append(var).append("}\n");
                }
                sb.append("\n");
            }

            // Sampler list
            sb.append("── Samplers scanned ──\n");
            for (SamplerInfo s : samplers) {
                sb.append("  - ").append(safe(s.getName())).append("\n");
            }
            sb.append("\n");

            // Correlation findings only — no parameterization section
            sb.append("════════════════════════════════════════════════════════\n");
            sb.append("=== CORRELATION ANALYSIS ===\n");
            if (result.getFormat().equals("JTL") || result.getFormat().equals("XML")) {
                sb.append("Source: View Results Tree / JTL runtime data.\n");
                sb.append("Server-generated values traced from responses to downstream requests.\n\n");
            } else {
                sb.append("Source: JMX static analysis — no runtime response data.\n");
                sb.append("Run the script and use 'Check Confirmed Correlation' for full runtime analysis.\n\n");
            }

            List<AnalysisFinding> filteredCorr = filterCorrelationFindings(result.getCorrelationFindings());
            if (filteredCorr.isEmpty()) {
                sb.append("No correlation candidates found.\n");
                sb.append("All dynamic values appear to already use ${...} variables.\n");
            } else {
                appendFindings(sb, filteredCorr);
            }

            appendOutput(sb.toString());
        } catch (Throwable t) {
            appendOutput(renderError("JMX analysis failed", t));
        }
    }

    // ──────────────────────────────────────────────────────────────────────────
    // Button handlers
    // ──────────────────────────────────────────────────────────────────────────

    private void runParameterizationCheck() {
        currentTab = "parameterization";
        outputArea.setText("");
        try {
            List<SamplerInfo> samplers = samplerCollector.collectSamplersFromRecordingControllers();
            boolean usedRecordingControllerScope = true;
            if (samplers.isEmpty()) {
                samplers = samplerCollector.collectSamplersFromCurrentScope();
                usedRecordingControllerScope = false;
            }

            StringBuilder sb = new StringBuilder();
            sb.append("DEBUG: plugin build = ").append(BUILD_MARKER).append("\n");
            sb.append("DEBUG: sampler count from recording controllers = ")
                    .append(usedRecordingControllerScope ? samplers.size() : 0)
                    .append("\n");
            if (!usedRecordingControllerScope) {
                sb.append("DEBUG: fallback sampler count from current scope = ")
                        .append(samplers.size())
                        .append("\n");
            }
            sb.append("\n");
            appendSamplerScanDiagnostics(sb, samplers);
            appendSamplerParameterSnapshot(sb, samplers);

            if (samplers.isEmpty()) {
                sb.append("No enabled HTTP samplers found in Recording Controller or current scope.\n");
                sb.append("Add/enable HTTP Request samplers and retry.");
                appendOutput(sb.toString());
                return;
            }

                List<AnalysisFinding> findings = filterParameterizationFindings(
                    parameterizationAnalyzer.analyze(samplers));

            sb.append("=== PARAMETERIZATION ANALYSIS ===\n");
            sb.append("Detects hardcoded user-input-like values using universal scoring heuristics.\n");
            sb.append("Already-parameterized values (${...}) and static/control values are excluded.\n");
            sb.append("Correlation-domain values (id/token/session/csrf/order/txn) are excluded.\n");
            sb.append("Values traced to prior server responses are excluded.\n\n");

            if (findings.isEmpty()) {
                sb.append("No parameterization candidates found.");
            } else {
                appendFindings(sb, findings);
            }
            appendOutput(sb.toString());
        } catch (Throwable t) {
            appendOutput(renderError("Parameterization analysis failed", t));
        }
    }

    private void runConfirmedCorrelationCheck() {
        currentTab = "correlation";
        outputArea.setText("");
        try {
            List<SamplerInfo> samplers = RuntimeSamplerStore.getAll();

            StringBuilder sb = new StringBuilder();
            sb.append("DEBUG: runtime sampler count = ").append(samplers.size()).append("\n\n");

            if (samplers.isEmpty()) {
                sb.append("No runtime request/response data captured.\n");
                sb.append("Run the test first so Confirmed Correlation can be analyzed.\n");
                sb.append("Ensure at least one of these listeners is active:\n");
                sb.append("1) AI Correlation Listener\n");
                sb.append("2) AI Analyzer (captures runtime via add() fallback).\n");
                appendOutput(sb.toString());
                return;
            }

                List<AnalysisFinding> findings = filterCorrelationFindings(
                    confirmedCorrelationAnalyzer.analyze(samplers));

            sb.append("=== CONFIRMED CORRELATION ANALYSIS ===\n");
            sb.append("Server-generated values found in responses and required in later requests.\n");
            sb.append("Mismatch (different hardcoded value) is also flagged as CONFIRMED_CORRELATION.\n");
            sb.append("Confidence score reflects strength of evidence (response source + value shape).\n\n");

            if (findings.isEmpty()) {
                sb.append("No confirmed correlation candidates found.\n");
                sb.append("Runtime data exists but no strict dependency was proven.\n\n");
                
                // Show sample response data to verify token extraction
                sb.append("=== DEBUG: Sample Response Data (first sampler with response) ===\n");
                for (SamplerInfo sampler : samplers) {
                    String resp = sampler.getResponseBody() != null ? sampler.getResponseBody() : "";
                    if (resp.length() > 50) {
                        sb.append("Sampler: ").append(sampler.getName()).append("\n");
                        sb.append("Response length: ").append(resp.length()).append(" chars\n");
                        // Show portion containing token
                        if (resp.toLowerCase().contains("token")) {
                            int idx = resp.toLowerCase().indexOf("token");
                            int start = Math.max(0, idx - 50);
                            int end = Math.min(resp.length(), idx + 200);
                            sb.append("Response preview (around 'token'):\n");
                            sb.append(resp.substring(start, end)).append("\n\n");
                        } else {
                            sb.append("Response preview:\n");
                            sb.append(resp.substring(0, Math.min(400, resp.length()))).append("\n\n");
                        }
                        break;
                    }
                }
                
                // Show sample request data to diagnose why tokens aren't detected
                sb.append("=== DEBUG: Scanning all samplers for POST data with token ===\n");
                int samplerWithData = 0;
                for (SamplerInfo sampler : samplers) {
                    String reqData = sampler.getRequestData() != null ? sampler.getRequestData() : "";
                    String body = sampler.getBody() != null ? sampler.getBody() : "";
                    String combined = reqData + "\n" + body;
                    
                    // Look for samplers with actual request body data
                    if (combined.length() > 50 && (combined.toLowerCase().contains("post") || combined.contains("="))) {
                        samplerWithData++;
                        sb.append("\n[Found #").append(samplerWithData).append("] ").append(sampler.getName()).append("\n");
                        sb.append("  Method: ").append(sampler.getMethod()).append("\n");
                        sb.append("  RequestData (").append(reqData.length()).append(" chars):\n");
                        sb.append(reqData.substring(0, Math.min(400, reqData.length()))).append("\n");
                        sb.append("  Body (").append(body.length()).append(" chars):\n");
                        sb.append(body.substring(0, Math.min(400, body.length()))).append("\n");
                        
                        if (samplerWithData >= 3) {
                            sb.append("\n... (showing first 3 samplers with data)\n");
                            break;
                        }
                    }
                }
                
                if (samplerWithData == 0) {
                    sb.append("No samplers with POST/request body data found!\n");
                    sb.append("Token might be in URL parameters or Cookies instead.\n");
                }
                
                appendRuntimeDiagnostics(sb, samplers);
            } else {
                appendFindings(sb, findings);
            }

            sb.append("\n");
            sb.append(confirmedCorrelationAnalyzer.buildTokenFlowSummary(samplers, findings));
            sb.append("\n");
            sb.append(confirmedCorrelationAnalyzer.buildTokenLifecycleSummary(samplers, findings));

            appendOutput(sb.toString());
        } catch (Throwable t) {
            appendOutput(renderError("Confirmed correlation analysis failed", t));
        }
    }




    // ──────────────────────────────────────────────────────────────────────────
    // Structured output renderer
    // ──────────────────────────────────────────────────────────────────────────

    private void appendFindings(StringBuilder sb, List<AnalysisFinding> findings) {
        int i = 1;
        for (AnalysisFinding f : findings) {
            if (i > 1) {
                sb.append("\n────────────────────────────────────────────────────────\n\n");
            }
            sb.append(i++).append(". Classification: ").append(safe(f.getTitle())).append("\n");
            sb.append("   Field: ").append(safe(f.getKey())).append("\n\n");

            String title = safe(f.getTitle());
            if ("CONFIRMED_CORRELATION".equals(title)
                    || "ALREADY_HANDLED".equals(title)
                    || "NOT_ACTIONABLE".equals(title)
                    || "POSSIBLE CORRELATION".equals(title)
                    || "POSSIBLE_CORRELATION".equals(title)) {
                appendCorrelationFinding(sb, f);
            } else {
                appendParameterizationFinding(sb, f);
            }
            sb.append("\n");
        }
    }

    private List<AnalysisFinding> filterParameterizationFindings(List<AnalysisFinding> findings) {
        List<AnalysisFinding> filtered = new ArrayList<>();
        for (AnalysisFinding f : findings) {
            if ("PARAMETERIZATION".equals(safe(f.getTitle()))) {
                filtered.add(f);
            }
        }
        return filtered;
    }

    private List<AnalysisFinding> filterCorrelationFindings(List<AnalysisFinding> findings) {
        List<AnalysisFinding> filtered = new ArrayList<>();
        for (AnalysisFinding f : findings) {
            String title = safe(f.getTitle());
            if ("CONFIRMED_CORRELATION".equals(title)
                    || "ALREADY_HANDLED".equals(title)
                    || "NOT_ACTIONABLE".equals(title)
                    || "POSSIBLE CORRELATION".equals(title)
                    || "POSSIBLE_CORRELATION".equals(title)) {
                filtered.add(f);
            }
        }
        return filtered;
    }

    private void appendSamplerScanDiagnostics(StringBuilder sb, List<SamplerInfo> samplers) {
        sb.append("DEBUG: scanned recorded samplers (all):\n");
        for (int i = 0; i < samplers.size(); i++) {
            SamplerInfo s = samplers.get(i);
            sb.append("  - ").append(safe(s.getName())).append("\n");
        }
        sb.append("\n");
    }

    private void appendSamplerParameterSnapshot(StringBuilder sb, List<SamplerInfo> samplers) {
        sb.append("DEBUG: sampler parameter snapshot (all samplers):\n");
        for (int i = 0; i < samplers.size(); i++) {
            SamplerInfo s = samplers.get(i);
            sb.append("  - ").append(safe(s.getName())).append("\n");

            java.util.Set<String> seenEntries = new java.util.LinkedHashSet<>();
            int structuredCount = 0;

            int added = appendUniqueEntries(sb, "[request params]", s.getParameters().entrySet(), seenEntries);
            structuredCount += added;

            added = appendUniqueEntries(sb, "[query params]", s.getQueryPairs().entrySet(), seenEntries);
            structuredCount += added;

            added = appendUniqueEntries(sb, "[form/body params]", s.getBodyPairs().entrySet(), seenEntries);
            structuredCount += added;

            if (structuredCount == 0) {
                boolean printedRaw = false;

                String rawBody = safe(s.getBody()).trim();
                if (!rawBody.isBlank()) {
                    sb.append("      [raw body]\n");
                    for (String line : rawBody.split("\\R")) {
                        String trimmed = line.trim();
                        if (!trimmed.isBlank()) {
                            sb.append("      ").append(trimmed).append("\n");
                            printedRaw = true;
                        }
                    }
                }

                String requestData = safe(s.getRequestData()).trim();
                if (!requestData.isBlank()) {
                    sb.append("      [request data]\n");
                    java.util.Set<String> seenLines = new java.util.LinkedHashSet<>();
                    for (String line : requestData.split("\\R")) {
                        String trimmed = line.trim();
                        if (!trimmed.isBlank() && seenLines.add(trimmed)) {
                            sb.append("      ").append(trimmed).append("\n");
                            printedRaw = true;
                        }
                    }
                }

                if (!printedRaw) {
                    sb.append("      (no request params captured)\n");
                }
            } else {
                // Structured params were found and rendered once each.
            }

            sb.append("\n");
        }
        sb.append("\n");
    }

    private int appendUniqueEntries(StringBuilder sb,
                                    String sectionTitle,
                                    java.util.Set<java.util.Map.Entry<String, String>> entries,
                                    java.util.Set<String> seenEntries) {
        java.util.List<String> newLines = new java.util.ArrayList<>();
        for (java.util.Map.Entry<String, String> e : entries) {
            String line = safe(e.getKey()) + " = " + safe(e.getValue());
            if (seenEntries.add(line)) {
                newLines.add(line);
            }
        }
        if (!newLines.isEmpty()) {
            sb.append("      ").append(sectionTitle).append("\n");
            for (String line : newLines) {
                sb.append("      ").append(line).append("\n");
            }
        }
        return newLines.size();
    }

    private void appendCorrelationFinding(StringBuilder sb, AnalysisFinding f) {
        sb.append("   Source:\n");
        appendAlignedRow(sb, "     ", "Sampler", safe(f.getSourceSamplerName()));
        appendAlignedRow(sb, "     ", "Location", safe(f.getSourceLocation()));
        appendAlignedRow(sb, "     ", "Extracted Value", safe(f.getExtractedValue()));
        sb.append("\n");

        // Primary target
        sb.append("   Target:\n");
        appendAlignedRow(sb, "     ", "Sampler", safe(f.getTargetSamplerName()));
        appendAlignedRow(sb, "     ", "Location", safe(f.getTargetLocation()));
        appendAlignedRow(sb, "     ", "Current Value", safe(f.getValue()));
        sb.append("\n");

        // Additional targets (merged from same-source findings)
        List<AnalysisFinding.TargetEntry> additionalTargets = f.getAdditionalTargets();
        for (int t = 0; t < additionalTargets.size(); t++) {
            AnalysisFinding.TargetEntry at = additionalTargets.get(t);
            sb.append("   Target (").append(t + 2).append("):\n");
            appendAlignedRow(sb, "     ", "Sampler", safe(at.samplerName));
            appendAlignedRow(sb, "     ", "Location", safe(at.location));
            appendAlignedRow(sb, "     ", "Current Value", safe(at.currentValue));
            sb.append("\n");
        }

        appendAdditionalCorrelationUsages(sb, f);

        appendReasonBlock(sb, safe(f.getReason()));
        sb.append("\n");

        sb.append("   Suggestion:\n");
        for (String line : safe(f.getSuggestion()).split("\n")) {
            sb.append("     ").append(line.trim()).append("\n");
        }
        sb.append("\n");

        String extType    = safe(f.getExtractorType());
        String extPattern = safe(f.getExtractorPattern());
        if (!extType.isBlank() || !extPattern.isBlank()) {
            sb.append("   Extractor Suggestion:\n");
            if (!extType.isBlank()) {
                appendAlignedRow(sb, "     ", "Type", extType);
            }
            if (!extPattern.isBlank()) {
                if (extType.contains("JSON")) {
                    appendAlignedRow(sb, "     ", "JSON Path", extPattern);
                } else {
                    appendAlignedRow(sb, "     ", "Expression", extPattern);
                    appendAlignedRow(sb, "     ", "Template", "$1$");
                }
            }
            // Use the clean field name (e.g. "_token") as the variable name.
            // getTargetOriginalKey() may hold a raw request-data key like "POST_data___token"
            // which is not what the user should name their extractor variable.
            String rawVar = safe(f.getKey()).replaceAll("[^a-zA-Z0-9_]", "_").replaceAll("_+", "_");
            if (rawVar.isBlank()) {
                rawVar = safe(f.getTargetOriginalKey()).replaceAll("[^a-zA-Z0-9_]", "_").replaceAll("_+", "_");
            }
            if (!rawVar.isBlank()) {
                appendAlignedRow(sb, "     ", "Variable", rawVar);
            }
        }

        // Show "Also present in" notes from responseTokenScan deduplication
        List<String> alsoIn = alsoInLocations(f);
        if (!alsoIn.isEmpty()) {
            sb.append("\n   Token also refreshed in:\n");
            for (String loc : alsoIn) {
                sb.append("     - ").append(loc).append("\n");
            }
        }
    }

    private List<String> alsoInLocations(AnalysisFinding finding) {
        List<String> result = new ArrayList<>();
        for (String loc : finding.getLocations()) {
            if (loc != null && loc.startsWith("Also present in: ")) {
                result.add(loc.substring("Also present in: ".length()).trim());
            }
        }
        return result;
    }

    private void appendAdditionalCorrelationUsages(StringBuilder sb, AnalysisFinding finding) {
        java.util.List<String> usages = correlationUsagePairs(finding);
        if (usages.size() <= 1) {
            return;
        }

        sb.append("   Additional Matched Usages:\n");
        for (int i = 1; i < usages.size(); i++) {
            sb.append("     - ").append(usages.get(i)).append("\n");
        }
        sb.append("\n");
    }

    private void appendParameterizationFinding(StringBuilder sb, AnalysisFinding f) {
        String samplerList = joinedSamplerNames(f);
        if (!samplerList.isBlank()) {
            appendAlignedRow(sb, "   ", "Samplers", samplerList);
        }
        appendAlignedRow(sb, "   ", "Location", safe(f.getTargetLocation()));
        // appendAlignedRow(sb, "   ", "Field", safe(f.getTargetOriginalKey()));
        appendAlignedRow(sb, "   ", "Current Value", safe(f.getValue()));
        sb.append("\n");
        appendReasonBlock(sb, safe(f.getReason()));
        sb.append("\n");
        sb.append("   Suggestion:\n");
        for (String line : safe(f.getSuggestion()).split("\n")) {
            sb.append("     ").append(line.trim()).append("\n");
        }
    }

    private void appendReasonBlock(StringBuilder sb, String reason) {
        String normalizedReason = safe(reason).trim();
        int evidenceIndex = normalizedReason.indexOf(" Evidence: ");
        if (evidenceIndex < 0) {
            appendAlignedRow(sb, "     ", "Reason", normalizedReason);
            return;
        }

        String summary = normalizedReason.substring(0, evidenceIndex).trim();
        String evidence = normalizedReason.substring(evidenceIndex + " Evidence: ".length()).trim();

        appendAlignedRow(sb, "     ", "Reason", summary);
        sb.append("   Evidence:\n");
        for (String part : evidence.split(",\\s*")) {
            if (!part.isBlank()) {
                sb.append("     - ").append(part.trim()).append("\n");
            }
        }
    }

    private void appendAlignedRow(StringBuilder sb, String indent, String label, String value) {
        final int labelWidth = 15;
        sb.append(indent)
            .append(String.format("%-" + labelWidth + "s", safe(label)))
            .append(" : ")
                .append(value)
                .append("\n");
    }

    private String joinedSamplerNames(AnalysisFinding finding) {
        java.util.LinkedHashSet<String> samplerNames = new java.util.LinkedHashSet<>();
        for (String location : finding.getLocations()) {
            if (location != null && location.startsWith("Sampler: ")) {
                samplerNames.add(location.substring("Sampler: ".length()).trim());
            }
        }
        return String.join(", ", samplerNames);
    }

    private java.util.List<String> correlationUsagePairs(AnalysisFinding finding) {
        java.util.List<String> usages = new java.util.ArrayList<>();
        String pendingSampler = "";

        for (String location : finding.getLocations()) {
            if (location == null) {
                continue;
            }
            if (location.startsWith("Matched usage: ")) {
                usages.add(location.substring("Matched usage: ".length()).trim());
                continue;
            }
            if (location.startsWith("Request usage:   ")) {
                pendingSampler = location.substring("Request usage:   ".length()).trim();
                continue;
            }
            if (location.startsWith("Target location: ")) {
                String targetLocation = location.substring("Target location: ".length()).trim();
                if (!pendingSampler.isBlank()) {
                    usages.add(pendingSampler + " (" + targetLocation + ")");
                    pendingSampler = "";
                }
            }
        }

        String primarySampler = safe(finding.getTargetSamplerName()).trim();
        String primaryLocation = safe(finding.getTargetLocation()).trim();
        String primaryUsage = primarySampler;
        if (!primarySampler.isBlank() && !primaryLocation.isBlank()) {
            primaryUsage = primarySampler + " (" + primaryLocation + ")";
        }

        if (!primaryUsage.isBlank() && !usages.isEmpty() && !primaryUsage.equals(usages.get(0))) {
            usages.add(0, primaryUsage);
        }

        return usages;
    }

    private String safe(String value) {
        return value == null ? "" : value;
    }

    private String renderError(String title, Throwable t) {
        StringWriter sw = new StringWriter();
        t.printStackTrace(new PrintWriter(sw));
        return title + "\n\n" + sw;
    }

    private void appendOutput(String text) {
        if (outputArea == null) {
            return;
        }

        String incoming = safe(text);
        if (incoming.isBlank()) {
            return;
        }

        if (!outputArea.getText().isBlank()) {
            outputArea.append("\n\n============================================================\n\n");
        }

        outputArea.append(incoming);
        saveCurrentTabOutput(outputArea.getText());
        outputArea.setCaretPosition(outputArea.getDocument().getLength());
    }

    private void saveCurrentTabOutput(String content) {
        if ("parameterization".equals(currentTab)) {
            parameterizationOutput = content;
        } else if ("correlation".equals(currentTab)) {
            correlationOutput = content;
        } else if ("jmx".equals(currentTab)) {
            jmxAnalysisOutput = content;
        }
    }

    private String loadCurrentTabOutput() {
        if ("parameterization".equals(currentTab)) {
            return parameterizationOutput;
        } else if ("correlation".equals(currentTab)) {
            return correlationOutput;
        }
        return "";
    }

    private void appendRuntimeDiagnostics(StringBuilder sb, List<SamplerInfo> samplers) {
        sb.append("Runtime diagnostics (first 12 samplers):\n");
        int limit = Math.min(samplers.size(), 12);
        for (int i = 0; i < limit; i++) {
            SamplerInfo s = samplers.get(i);
            int respLen = safe(s.getResponseBody()).length();
            int hdrLen = safe(s.getResponseHeaders()).length();
            sb.append("  ")
                    .append(i + 1)
                    .append(") ")
                    .append(safe(s.getName()))
                    .append(" | method=")
                    .append(safe(s.getMethod()))
                    .append(" | responseLen=")
                    .append(respLen)
                    .append(" | headerLen=")
                    .append(hdrLen)
                    .append("\n");
        }
        if (samplers.size() > limit) {
            sb.append("  ... total samplers: ").append(samplers.size()).append("\n");
        }
    }
}