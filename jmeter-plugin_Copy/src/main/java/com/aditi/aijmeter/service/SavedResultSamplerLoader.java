package com.aditi.aijmeter.service;

import com.aditi.aijmeter.model.SamplerInfo;
import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.Node;
import org.w3c.dom.NodeList;
import org.xml.sax.InputSource;
import org.xml.sax.SAXParseException;

import javax.xml.parsers.DocumentBuilder;
import javax.xml.parsers.DocumentBuilderFactory;
import java.io.BufferedReader;
import java.io.File;
import java.io.IOException;
import java.io.StringReader;
import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Loads HTTP request/response samples from a saved result file (JTL/XML/CSV)
 * into SamplerInfo entries that can be analyzed by the existing correlation engine.
 */
public class SavedResultSamplerLoader {

    private static final Pattern NUMERIC_XML_CHAR_REF = Pattern.compile("&#(x[0-9a-fA-F]+|\\d+);");

    public enum FileFormat {
        JMX,
        JTL_XML,
        JTL_CSV
    }

    public static class LoadResult {
        private final List<SamplerInfo> samplers;
        private final FileFormat format;
        private final List<String> notes;
        private final Set<String> alreadyExtractedVars; // variables with existing extractors in JMX

        public LoadResult(List<SamplerInfo> samplers, FileFormat format,
                          List<String> notes, Set<String> alreadyExtractedVars) {
            this.samplers = samplers;
            this.format = format;
            this.notes = notes;
            this.alreadyExtractedVars = alreadyExtractedVars != null
                    ? alreadyExtractedVars : new java.util.LinkedHashSet<>();
        }

        // Backward-compatible constructor
        public LoadResult(List<SamplerInfo> samplers, FileFormat format, List<String> notes) {
            this(samplers, format, notes, new java.util.LinkedHashSet<>());
        }

        public List<SamplerInfo> getSamplers() { return samplers; }
        public FileFormat getFormat() { return format; }
        public List<String> getNotes() { return notes; }
        public Set<String> getAlreadyExtractedVars() { return alreadyExtractedVars; }
    }

    public LoadResult load(File file) throws Exception {
        if (file == null) {
            throw new IllegalArgumentException("No file selected.");
        }
        if (!file.exists() || !file.isFile()) {
            throw new IllegalArgumentException("Selected path is not a readable file: " + file.getAbsolutePath());
        }

        String nameLower = file.getName().toLowerCase(Locale.ROOT);
        if (nameLower.endsWith(".jmx")) {
            return loadJmx(file);
        }

        if (looksLikeXml(file)) {
            return loadXml(file);
        }
        return loadCsv(file);
    }

    private LoadResult loadJmx(File file) throws Exception {
        List<SamplerInfo> samplers = new ArrayList<>();
        List<String> notes = new ArrayList<>();
        Set<String> alreadyExtractedVars = new LinkedHashSet<>();

        DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
        dbf.setNamespaceAware(false);
        dbf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        dbf.setFeature("http://xml.org/sax/features/external-general-entities", false);
        dbf.setFeature("http://xml.org/sax/features/external-parameter-entities", false);

        DocumentBuilder db = dbf.newDocumentBuilder();
        Document doc = db.parse(file);

        // ── Collect all extractor variable names already present in the JMX ──
        collectExtractorVarNames(doc, alreadyExtractedVars);

        // ── Build sampler list ──
        NodeList httpSamplers = doc.getElementsByTagName("HTTPSamplerProxy");
        for (int i = 0; i < httpSamplers.getLength(); i++) {
            Node node = httpSamplers.item(i);
            if (!(node instanceof Element samplerElement)) {
                continue;
            }

            String name     = safe(samplerElement.getAttribute("testname"));
            String method   = readPropertyValue(samplerElement, "HTTPSampler.method", "GET");
            String protocol = readPropertyValue(samplerElement, "HTTPSampler.protocol", "");
            String domain   = readPropertyValue(samplerElement, "HTTPSampler.domain", "");
            String port     = readPropertyValue(samplerElement, "HTTPSampler.port", "");
            String path     = readPropertyValue(samplerElement, "HTTPSampler.path", "");

            Map<String, String> queryPairs  = extractQueryPairs(path);
            Map<String, String> bodyPairs   = new LinkedHashMap<>();
            Map<String, String> samplerArgs = extractJmxSamplerArguments(samplerElement);
            boolean isBodyMethod = isBodyMethod(method);

            if (isBodyMethod) {
                bodyPairs.putAll(samplerArgs);
            } else {
                queryPairs.putAll(samplerArgs);
            }

            Map<String, String> parameters = mergeMaps(queryPairs, bodyPairs);
            String url         = buildJmxUrl(protocol, domain, port, path);
            String body        = buildBodyFromPairs(bodyPairs);
            String samplerData = buildSamplerDataPreview(method, url, body);

            // Build a synthetic response stub from extractor variable references
            // scoped to this sampler's sibling extractors — helps parameterization
            // analyzer see which fields are already handled.
            String syntheticResponse = buildSyntheticResponseStub(samplerElement, alreadyExtractedVars);

            samplers.add(new SamplerInfo(
                    name,
                    method,
                    url,
                    parameters,
                    queryPairs,
                    bodyPairs,
                    body,
                    samplerData,
                    syntheticResponse,
                    ""
            ));
        }

        if (samplers.isEmpty()) {
            notes.add("No HTTPSamplerProxy entries found in JMX file.");
        }
        notes.add("Static JMX analysis: request params and URL paths analyzed.");
        notes.add("Already-correlated variables (" + alreadyExtractedVars.size()
                + " found): " + String.join(", ", alreadyExtractedVars));
        notes.add("Correlation findings limited to parameterization and missing-extractor detection.");

        return new LoadResult(samplers, FileFormat.JMX, notes, alreadyExtractedVars);
    }

    /**
     * Collects all extractor reference names (RegexExtractor, BoundaryExtractor,
     * JSONPathExtractor) present anywhere in the JMX document.
     */
    private void collectExtractorVarNames(Document doc, Set<String> vars) {
        String[] extractorTags = {
            "RegexExtractor", "BoundaryExtractor",
            "JSONPathExtractor", "JSONPointerExtractor", "XPathExtractor"
        };
        String[] refNameProps = {
            "RegexExtractor.refname", "BoundaryExtractor.refname",
            "JSONPathExtractor.refname", "JSONPointerExtractor.referenceName",
            "XPathExtractor.refname"
        };

        for (int t = 0; t < extractorTags.length; t++) {
            NodeList extractors = doc.getElementsByTagName(extractorTags[t]);
            for (int i = 0; i < extractors.getLength(); i++) {
                Node node = extractors.item(i);
                if (!(node instanceof Element element)) continue;
                String refName = readNodeTextByTagAndName(element, "stringProp", refNameProps[t]);
                if (!refName.isBlank()) {
                    vars.add(refName.trim().toLowerCase(Locale.ROOT));
                }
            }
        }
    }

    /**
     * Builds a minimal synthetic response body string for this sampler by
     * finding sibling extractors and injecting their variable names as
     * placeholder JSON key-value pairs. This allows the correlation analyzer
     * to recognize which fields already have extractors.
     */
    private String buildSyntheticResponseStub(Element samplerElement,
                                               Set<String> allExtractedVars) {
        if (allExtractedVars.isEmpty()) return "";
        // Emit a JSON-like stub so the analyzer sees known variable names as
        // already-present in a "response" — preventing false findings.
        StringBuilder sb = new StringBuilder("{");
        boolean first = true;
        for (String varName : allExtractedVars) {
            if (!first) sb.append(",");
            // Value is a placeholder that looks like a dynamic token
            sb.append("\"").append(varName).append("\":\"ALREADY_EXTRACTED_PLACEHOLDER\"");
            first = false;
        }
        sb.append("}");
        return sb.toString();
    }

    private LoadResult loadXml(File file) throws Exception {
        List<SamplerInfo> samplers = new ArrayList<>();
        List<String> notes = new ArrayList<>();

        Document doc = parseXmlDocument(file, notes);

        NodeList httpSamples = doc.getElementsByTagName("httpSample");
        NodeList genericSamples = doc.getElementsByTagName("sample");

        extractXmlSamples(httpSamples, samplers);
        extractXmlSamples(genericSamples, samplers);

        if (samplers.isEmpty()) {
            notes.add("No <httpSample> or <sample> entries found in XML result file.");
        }

        return new LoadResult(samplers, FileFormat.JTL_XML, notes);
    }

    private Document parseXmlDocument(File file, List<String> notes) throws Exception {
        DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
        dbf.setNamespaceAware(false);
        dbf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        dbf.setFeature("http://xml.org/sax/features/external-general-entities", false);
        dbf.setFeature("http://xml.org/sax/features/external-parameter-entities", false);

        DocumentBuilder db = dbf.newDocumentBuilder();
        try {
            return db.parse(file);
        } catch (SAXParseException parseException) {
            String rawXml = Files.readString(file.toPath(), StandardCharsets.UTF_8);
            String sanitizedXml = sanitizeXmlForParser(rawXml);

            if (sanitizedXml.equals(rawXml)) {
                throw parseException;
            }

            notes.add("XML had invalid character references/control chars (e.g. &#x0;). Sanitized and parsed successfully.");
            InputSource inputSource = new InputSource(new StringReader(sanitizedXml));
            return db.parse(inputSource);
        }
    }

    private String sanitizeXmlForParser(String xml) {
        if (xml == null || xml.isEmpty()) {
            return "";
        }

        String withoutInvalidRefs = stripInvalidNumericCharReferences(xml);
        return stripInvalidXmlCodePoints(withoutInvalidRefs);
    }

    private String stripInvalidNumericCharReferences(String xml) {
        Matcher matcher = NUMERIC_XML_CHAR_REF.matcher(xml);
        StringBuffer out = new StringBuffer();

        while (matcher.find()) {
            String token = matcher.group(1);
            int codePoint = parseNumericCharRef(token);
            if (codePoint >= 0 && isValidXmlCodePoint(codePoint)) {
                matcher.appendReplacement(out, Matcher.quoteReplacement(matcher.group(0)));
            } else {
                matcher.appendReplacement(out, "");
            }
        }
        matcher.appendTail(out);
        return out.toString();
    }

    private int parseNumericCharRef(String token) {
        try {
            if (token == null || token.isEmpty()) {
                return -1;
            }
            if (token.charAt(0) == 'x' || token.charAt(0) == 'X') {
                return Integer.parseInt(token.substring(1), 16);
            }
            return Integer.parseInt(token, 10);
        } catch (NumberFormatException ignored) {
            return -1;
        }
    }

    private String stripInvalidXmlCodePoints(String xml) {
        StringBuilder sb = new StringBuilder(xml.length());
        for (int i = 0; i < xml.length(); ) {
            int codePoint = xml.codePointAt(i);
            if (isValidXmlCodePoint(codePoint)) {
                sb.appendCodePoint(codePoint);
            }
            i += Character.charCount(codePoint);
        }
        return sb.toString();
    }

    private boolean isValidXmlCodePoint(int codePoint) {
        return codePoint == 0x9
                || codePoint == 0xA
                || codePoint == 0xD
                || (codePoint >= 0x20 && codePoint <= 0xD7FF)
                || (codePoint >= 0xE000 && codePoint <= 0xFFFD)
                || (codePoint >= 0x10000 && codePoint <= 0x10FFFF);
    }

    private void extractXmlSamples(NodeList nodeList, List<SamplerInfo> samplers) {
        for (int i = 0; i < nodeList.getLength(); i++) {
            Node node = nodeList.item(i);
            if (!(node instanceof Element element)) {
                continue;
            }

            String samplerData = childText(element, "samplerData");
            String responseBody = childText(element, "responseData");
            String responseHeaders = childText(element, "responseHeader");

            String name = safe(element.getAttribute("lb"));
            String url = safe(element.getAttribute("URL"));
            if (url.isBlank()) {
                url = extractUrlFromSamplerData(samplerData);
            }

            String method = extractMethodFromSamplerData(samplerData);
            if (method.isBlank()) {
                method = safe(element.getAttribute("METHOD"));
            }

            Map<String, String> queryPairs = extractQueryPairs(url);
            Map<String, String> bodyPairs = extractBodyPairsFromSamplerData(samplerData);
            Map<String, String> parameters = mergeMaps(queryPairs, bodyPairs);
            String body = buildBodyFromPairs(bodyPairs);

            samplers.add(new SamplerInfo(
                    name,
                    method,
                    url,
                    parameters,
                    queryPairs,
                    bodyPairs,
                    body,
                    samplerData,
                    responseBody,
                    responseHeaders
            ));
        }
    }

    private LoadResult loadCsv(File file) throws IOException {
        List<SamplerInfo> samplers = new ArrayList<>();
        List<String> notes = new ArrayList<>();

        try (BufferedReader reader = Files.newBufferedReader(file.toPath(), StandardCharsets.UTF_8)) {
            String headerLine = reader.readLine();
            if (headerLine == null || headerLine.isBlank()) {
                return new LoadResult(samplers, FileFormat.JTL_CSV, List.of("CSV result file is empty."));
            }

            List<String> headers = parseCsvLine(headerLine);
            Map<String, Integer> index = headerIndex(headers);

            boolean hasResponseBodyColumn = hasAnyColumn(index, "responseData", "response_data", "response");
            if (!hasResponseBodyColumn) {
                notes.add("CSV does not include responseData column; deep response-token detection may be limited.");
            }

            String line;
            while ((line = reader.readLine()) != null) {
                if (line.isBlank()) {
                    continue;
                }

                List<String> values = parseCsvLine(line);
                String name = getCsvValue(values, index, "label", "lb", "samplerLabel");
                String method = getCsvValue(values, index, "method", "httpMethod", "requestMethod");
                String url = getCsvValue(values, index, "URL", "url");
                String samplerData = getCsvValue(values, index, "samplerData", "requestData", "request");
                String responseBody = getCsvValue(values, index, "responseData", "response_data", "response");
                String responseHeaders = getCsvValue(values, index, "responseHeaders", "responseHeader", "headers");

                if (url.isBlank()) {
                    url = extractUrlFromSamplerData(samplerData);
                }
                if (method.isBlank()) {
                    method = extractMethodFromSamplerData(samplerData);
                }

                Map<String, String> queryPairs = extractQueryPairs(url);
                Map<String, String> bodyPairs = extractBodyPairsFromSamplerData(samplerData);
                Map<String, String> parameters = mergeMaps(queryPairs, bodyPairs);
                String body = buildBodyFromPairs(bodyPairs);

                samplers.add(new SamplerInfo(
                        name,
                        method,
                        url,
                        parameters,
                        queryPairs,
                        bodyPairs,
                        body,
                        samplerData,
                        responseBody,
                        responseHeaders
                ));
            }
        }

        if (samplers.isEmpty()) {
            notes.add("No sample rows found in CSV result file.");
        }

        return new LoadResult(samplers, FileFormat.JTL_CSV, notes);
    }

    private boolean looksLikeXml(File file) throws IOException {
        try (BufferedReader reader = Files.newBufferedReader(file.toPath(), StandardCharsets.UTF_8)) {
            int ch;
            do {
                ch = reader.read();
            } while (ch != -1 && Character.isWhitespace(ch));
            return ch == '<';
        }
    }

    private String childText(Element element, String tagName) {
        NodeList list = element.getElementsByTagName(tagName);
        if (list.getLength() == 0) {
            return "";
        }
        Node node = list.item(0);
        return node == null ? "" : safe(node.getTextContent());
    }

    private Map<String, Integer> headerIndex(List<String> headers) {
        Map<String, Integer> index = new LinkedHashMap<>();
        for (int i = 0; i < headers.size(); i++) {
            index.put(normalizeHeader(headers.get(i)), i);
        }
        return index;
    }

    private boolean hasAnyColumn(Map<String, Integer> index, String... names) {
        for (String name : names) {
            if (index.containsKey(normalizeHeader(name))) {
                return true;
            }
        }
        return false;
    }

    private String getCsvValue(List<String> values, Map<String, Integer> index, String... names) {
        for (String name : names) {
            Integer idx = index.get(normalizeHeader(name));
            if (idx != null && idx >= 0 && idx < values.size()) {
                return safe(values.get(idx));
            }
        }
        return "";
    }

    private String normalizeHeader(String value) {
        return safe(value).trim().toLowerCase(Locale.ROOT).replace(" ", "");
    }

    private List<String> parseCsvLine(String line) {
        List<String> out = new ArrayList<>();
        if (line == null) {
            return out;
        }

        StringBuilder current = new StringBuilder();
        boolean inQuotes = false;

        for (int i = 0; i < line.length(); i++) {
            char c = line.charAt(i);
            if (c == '"') {
                if (inQuotes && i + 1 < line.length() && line.charAt(i + 1) == '"') {
                    current.append('"');
                    i++;
                } else {
                    inQuotes = !inQuotes;
                }
                continue;
            }

            if (c == ',' && !inQuotes) {
                out.add(current.toString());
                current.setLength(0);
                continue;
            }

            current.append(c);
        }

        out.add(current.toString());
        return out;
    }

    private String extractMethodFromSamplerData(String samplerData) {
        String data = safe(samplerData).trim();
        if (data.isEmpty()) {
            return "";
        }

        String firstLine = data.split("\\R", 2)[0].trim();
        String upper = firstLine.toUpperCase(Locale.ROOT);

        if (upper.startsWith("GET ")) return "GET";
        if (upper.startsWith("POST ")) return "POST";
        if (upper.startsWith("PUT ")) return "PUT";
        if (upper.startsWith("DELETE ")) return "DELETE";
        if (upper.startsWith("PATCH ")) return "PATCH";
        if (upper.startsWith("HEAD ")) return "HEAD";
        if (upper.startsWith("OPTIONS ")) return "OPTIONS";

        String lower = data.toLowerCase(Locale.ROOT);
        if (lower.contains("\\npost data:") || lower.startsWith("post data:")) return "POST";
        if (lower.contains("\\nput data:") || lower.startsWith("put data:")) return "PUT";
        if (lower.contains("\\npatch data:") || lower.startsWith("patch data:")) return "PATCH";
        if (lower.contains("\\ndelete data:") || lower.startsWith("delete data:")) return "DELETE";

        return "";
    }

    private String extractUrlFromSamplerData(String samplerData) {
        String data = safe(samplerData).trim();
        if (data.isEmpty()) {
            return "";
        }

        String firstLine = data.split("\\R", 2)[0].trim();
        int firstSpace = firstLine.indexOf(' ');
        if (firstSpace < 0) {
            return "";
        }

        int secondSpace = firstLine.indexOf(' ', firstSpace + 1);
        if (secondSpace > firstSpace) {
            return firstLine.substring(firstSpace + 1, secondSpace).trim();
        }

        return firstLine.substring(firstSpace + 1).trim();
    }

    private Map<String, String> extractQueryPairs(String url) {
        Map<String, String> pairs = new LinkedHashMap<>();
        if (url == null || url.isBlank()) {
            return pairs;
        }

        try {
            URI uri = URI.create(url.trim());
            String query = uri.getRawQuery();
            if (query == null || query.isBlank()) {
                return pairs;
            }
            parseKeyValueString(query, pairs);
        } catch (Exception ignored) {
            int q = url.indexOf('?');
            if (q >= 0 && q + 1 < url.length()) {
                parseKeyValueString(url.substring(q + 1), pairs);
            }
        }

        return pairs;
    }

    private Map<String, String> extractBodyPairsFromSamplerData(String samplerData) {
        Map<String, String> bodyPairs = new LinkedHashMap<>();
        String data = safe(samplerData);
        if (data.isBlank()) {
            return bodyPairs;
        }

        String marker = null;
        String lower = data.toLowerCase(Locale.ROOT);
        if (lower.contains("\npost data:")) marker = "post data:";
        else if (lower.contains("\nput data:")) marker = "put data:";
        else if (lower.contains("\npatch data:")) marker = "patch data:";
        else if (lower.contains("\ndelete data:")) marker = "delete data:";
        else if (lower.startsWith("post data:")) marker = "post data:";
        else if (lower.startsWith("put data:")) marker = "put data:";
        else if (lower.startsWith("patch data:")) marker = "patch data:";
        else if (lower.startsWith("delete data:")) marker = "delete data:";

        if (marker == null) {
            return bodyPairs;
        }

        int idx = lower.indexOf(marker);
        if (idx < 0) {
            return bodyPairs;
        }

        String body = data.substring(idx + marker.length()).trim();
        if (body.startsWith("\n") || body.startsWith("\r")) {
            body = body.stripLeading();
        }

        int nextHeader = body.indexOf("\n\n");
        if (nextHeader > 0) {
            body = body.substring(0, nextHeader).trim();
        }

        parseKeyValueString(body, bodyPairs);
        return bodyPairs;
    }

    private void parseKeyValueString(String raw, Map<String, String> out) {
        if (raw == null || raw.isBlank()) {
            return;
        }

        String[] chunks = raw.split("[&\\n\\r;]");
        for (String chunk : chunks) {
            if (chunk == null) {
                continue;
            }
            String token = chunk.trim();
            if (token.isEmpty()) {
                continue;
            }

            int eq = token.indexOf('=');
            if (eq <= 0) {
                continue;
            }

            String key = decode(token.substring(0, eq).trim());
            String value = decode(token.substring(eq + 1).trim());
            if (!key.isEmpty()) {
                out.putIfAbsent(key, value);
            }
        }
    }

    private String buildBodyFromPairs(Map<String, String> pairs) {
        if (pairs == null || pairs.isEmpty()) {
            return "";
        }

        StringBuilder sb = new StringBuilder();
        boolean first = true;
        for (Map.Entry<String, String> e : pairs.entrySet()) {
            if (!first) {
                sb.append('&');
            }
            sb.append(e.getKey()).append('=').append(e.getValue());
            first = false;
        }
        return sb.toString();
    }

    private String readPropertyValue(Element root, String propertyName, String defaultValue) {
        String value = readNodeTextByTagAndName(root, "stringProp", propertyName);
        if (!value.isBlank()) {
            return value;
        }

        value = readNodeTextByTagAndName(root, "boolProp", propertyName);
        if (!value.isBlank()) {
            return value;
        }

        return defaultValue;
    }

    private String readNodeTextByTagAndName(Element root, String tagName, String propertyName) {
        NodeList nodes = root.getElementsByTagName(tagName);
        for (int i = 0; i < nodes.getLength(); i++) {
            Node node = nodes.item(i);
            if (!(node instanceof Element element)) {
                continue;
            }
            String name = safe(element.getAttribute("name"));
            if (propertyName.equals(name)) {
                return safe(element.getTextContent()).trim();
            }
        }
        return "";
    }

    private Map<String, String> extractJmxSamplerArguments(Element samplerElement) {
        Map<String, String> args = new LinkedHashMap<>();
        NodeList argumentNodes = samplerElement.getElementsByTagName("elementProp");
        for (int i = 0; i < argumentNodes.getLength(); i++) {
            Node node = argumentNodes.item(i);
            if (!(node instanceof Element argumentElement)) {
                continue;
            }
            String elementType = safe(argumentElement.getAttribute("elementType"));
            if (!"HTTPArgument".equals(elementType)) {
                continue;
            }

            String key = readNodeTextByTagAndName(argumentElement, "stringProp", "Argument.name");
            String value = readNodeTextByTagAndName(argumentElement, "stringProp", "Argument.value");

            if (key.isBlank()) {
                key = "__raw_body__";
            }
            args.putIfAbsent(key, value);
        }
        return args;
    }

    private boolean isBodyMethod(String method) {
        String upper = safe(method).toUpperCase(Locale.ROOT);
        return "POST".equals(upper) || "PUT".equals(upper) || "PATCH".equals(upper) || "DELETE".equals(upper);
    }

    private String buildJmxUrl(String protocol, String domain, String port, String path) {
        String normalizedPath = safe(path);
        if (!normalizedPath.startsWith("/")) {
            normalizedPath = "/" + normalizedPath;
        }

        if (safe(domain).isBlank()) {
            return normalizedPath;
        }

        String scheme = safe(protocol).isBlank() ? "http" : safe(protocol);
        StringBuilder sb = new StringBuilder();
        sb.append(scheme).append("://").append(domain);

        String p = safe(port).trim();
        if (!p.isBlank()) {
            sb.append(':').append(p);
        }

        sb.append(normalizedPath);
        return sb.toString();
    }

    private String buildSamplerDataPreview(String method, String url, String body) {
        String upperMethod = safe(method).isBlank() ? "GET" : safe(method).toUpperCase(Locale.ROOT);
        StringBuilder sb = new StringBuilder();
        sb.append(upperMethod).append(' ').append(safe(url));
        if (!safe(body).isBlank()) {
            sb.append("\nPost data:\n").append(body);
        }
        return sb.toString();
    }

    private Map<String, String> mergeMaps(Map<String, String> first, Map<String, String> second) {
        Map<String, String> merged = new LinkedHashMap<>();
        if (first != null) {
            merged.putAll(first);
        }
        if (second != null) {
            merged.putAll(second);
        }
        return merged;
    }

    private String decode(String value) {
        try {
            return URLDecoder.decode(value, StandardCharsets.UTF_8);
        } catch (Exception ignored) {
            return value;
        }
    }

    private String safe(String value) {
        return value == null ? "" : value;
    }
}