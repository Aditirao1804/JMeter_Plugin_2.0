package com.aditi.aijmeter.service;

import com.aditi.aijmeter.model.SamplerInfo;
import org.apache.jmeter.config.Argument;
import org.apache.jmeter.config.Arguments;
import org.apache.jmeter.gui.GuiPackage;
import org.apache.jmeter.gui.tree.JMeterTreeModel;
import org.apache.jmeter.gui.tree.JMeterTreeNode;
import org.apache.jmeter.protocol.http.control.RecordingController;
import org.apache.jmeter.protocol.http.sampler.HTTPSampleResult;
import org.apache.jmeter.protocol.http.sampler.HTTPSamplerProxy;
import org.apache.jmeter.samplers.SampleResult;
import org.apache.jmeter.testelement.property.JMeterProperty;

import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Enumeration;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

public class SamplerCollector {

    private final List<SamplerInfo> runtimeSamplers = new ArrayList<>();

    public List<SamplerInfo> collectSamplersFromCurrentScope() {
        List<SamplerInfo> samplers = new ArrayList<>();

        GuiPackage guiPackage = GuiPackage.getInstance();
        if (guiPackage == null) {
            return samplers;
        }

        JMeterTreeModel treeModel = guiPackage.getTreeModel();
        if (treeModel == null) {
            return samplers;
        }

        Object rootObj = treeModel.getRoot();
        if (!(rootObj instanceof JMeterTreeNode)) {
            return samplers;
        }

        JMeterTreeNode root = (JMeterTreeNode) rootObj;
        collectFromNode(root, samplers, false);

        return samplers;
    }

    public List<SamplerInfo> collectSamplersFromRecordingControllers() {
        List<SamplerInfo> samplers = new ArrayList<>();

        GuiPackage guiPackage = GuiPackage.getInstance();
        if (guiPackage == null) {
            return samplers;
        }

        JMeterTreeModel treeModel = guiPackage.getTreeModel();
        if (treeModel == null) {
            return samplers;
        }

        Object rootObj = treeModel.getRoot();
        if (!(rootObj instanceof JMeterTreeNode)) {
            return samplers;
        }

        JMeterTreeNode root = (JMeterTreeNode) rootObj;
        collectFromNode(root, samplers, true);

        return samplers;
    }

    private void collectFromNode(JMeterTreeNode node, List<SamplerInfo> samplers, boolean recordingOnly) {
        if (node == null) {
            return;
        }

        boolean inRecordingScope = isInsideRecordingController(node);
        Object userObject = node.getUserObject();

        if (userObject instanceof HTTPSamplerProxy) {
            HTTPSamplerProxy sampler = (HTTPSamplerProxy) userObject;

            if (!sampler.isEnabled()) {
                return;
            }

            if (recordingOnly && !inRecordingScope) {
                return;
            }

            String name = safe(sampler.getName());
            String method = safe(sampler.getMethod());
            String url = buildFullUrl(sampler);

            Map<String, String> parameters = extractParameters(sampler);
            Map<String, String> queryPairs = extractQueryPairs(url);
            Map<String, String> bodyPairs = extractBodyPairs(sampler);
            String body = extractBody(sampler);

            samplers.add(new SamplerInfo(
                    name,
                    method,
                    url,
                    parameters,
                    queryPairs,
                    bodyPairs,
                    body,
                    "",
                    ""
            ));
        }

        Enumeration<?> children = node.children();
        while (children.hasMoreElements()) {
            Object childObj = children.nextElement();
            if (childObj instanceof JMeterTreeNode) {
                collectFromNode((JMeterTreeNode) childObj, samplers, recordingOnly);
            }
        }
    }

    private boolean isInsideRecordingController(JMeterTreeNode node) {
        JMeterTreeNode current = node;
        while (current != null) {
            Object userObject = current.getUserObject();
            if (userObject instanceof RecordingController) {
                return true;
            }

            Object parent = current.getParent();
            if (!(parent instanceof JMeterTreeNode)) {
                break;
            }
            current = (JMeterTreeNode) parent;
        }
        return false;
    }

    public synchronized void addRuntimeSample(SampleResult result) {
        if (result instanceof HTTPSampleResult httpResult) {
            addHttpSample(httpResult);
            // Fall through to also process sub-results below
        } else if (looksLikeHttpSample(result)) {
            // Some runs provide generic SampleResult instead of HTTPSampleResult.
            // If samplerData contains an HTTP request line, capture it as HTTP runtime data.
            addGenericHttpSample(result);
        }

        if (result.getSubResults() != null) {
            for (SampleResult sub : result.getSubResults()) {
                addRuntimeSample(sub);
            }
        }
    }

    private void addHttpSample(HTTPSampleResult httpResult) {
        String name = safe(httpResult.getSampleLabel());
        String method = extractMethodFromSamplerData(httpResult.getSamplerData());
        String url = extractUrl(httpResult);

        String requestData = safe(httpResult.getSamplerData());
        String responseBody = safe(httpResult.getResponseDataAsString());
        String responseHeaders = safe(httpResult.getResponseHeaders());

        Map<String, String> queryPairs = extractQueryPairs(url);
        Map<String, String> bodyPairs = extractBodyPairsFromSamplerData(requestData);
        Map<String, String> parameters = mergeMaps(queryPairs, bodyPairs);
        String body = buildBodyFromPairs(bodyPairs);

        runtimeSamplers.add(new SamplerInfo(
                name,
                method,
                url,
                parameters,
                queryPairs,
                bodyPairs,
                body,
                requestData,
                responseBody,
                responseHeaders
        ));
    }

    private void addGenericHttpSample(SampleResult result) {
        String requestData = safe(result.getSamplerData());
        String responseBody = safe(result.getResponseDataAsString());
        String responseHeaders = safe(result.getResponseHeaders());
        String url = extractUrlFromSamplerData(requestData);
        String method = extractMethodFromSamplerData(requestData);

        Map<String, String> queryPairs = extractQueryPairs(url);
        Map<String, String> bodyPairs = extractBodyPairsFromSamplerData(requestData);
        Map<String, String> parameters = mergeMaps(queryPairs, bodyPairs);
        String body = buildBodyFromPairs(bodyPairs);

        runtimeSamplers.add(new SamplerInfo(
                safe(result.getSampleLabel()),
                method,
                url,
                parameters,
                queryPairs,
                bodyPairs,
                body,
                requestData,
                responseBody,
                responseHeaders
        ));
    }

    public synchronized List<SamplerInfo> getRuntimeSamplers() {
        return new ArrayList<>(runtimeSamplers);
    }

    public synchronized void clearRuntimeSamplers() {
        runtimeSamplers.clear();
    }

    private String buildFullUrl(HTTPSamplerProxy sampler) {
        String protocol = safe(sampler.getProtocol());
        String domain = safe(sampler.getDomain());
        String path = safe(sampler.getPath());

        StringBuilder sb = new StringBuilder();

        if (!protocol.isBlank()) {
            sb.append(protocol).append("://");
        }

        sb.append(domain);

        int port = sampler.getPort();
        if (port > 0) {
            sb.append(":").append(port);
        }

        if (!path.isBlank()) {
            if (!path.startsWith("/")) {
                sb.append("/");
            }
            sb.append(path);
        }

        return sb.toString();
    }

    private String extractUrl(HTTPSampleResult result) {
        try {
            if (result.getURL() != null) {
                return result.getURL().toString();
            }
        } catch (Exception ignored) {
        }

        String samplerData = safe(result.getSamplerData());
        String[] lines = samplerData.split("\\R");
        if (lines.length > 0) {
            String first = lines[0].trim();
            int firstSpace = first.indexOf(' ');
            int secondSpace = first.indexOf(' ', firstSpace + 1);

            if (firstSpace >= 0 && secondSpace > firstSpace) {
                return first.substring(firstSpace + 1, secondSpace).trim();
            }

            if (first.startsWith("GET ") || first.startsWith("POST ")
                    || first.startsWith("PUT ") || first.startsWith("DELETE ")
                    || first.startsWith("PATCH ")) {
                return first.substring(first.indexOf(' ') + 1).trim();
            }
        }

        return "";
    }

    private String extractMethodFromSamplerData(String samplerData) {
        String data = safe(samplerData).trim();
        if (data.isEmpty()) {
            return "";
        }

        String lowerData = data.toLowerCase();
        if (lowerData.contains("\npost data:") || lowerData.startsWith("post data:")) return "POST";
        if (lowerData.contains("\nput data:") || lowerData.startsWith("put data:")) return "PUT";
        if (lowerData.contains("\npatch data:") || lowerData.startsWith("patch data:")) return "PATCH";
        if (lowerData.contains("\ndelete data:") || lowerData.startsWith("delete data:")) return "DELETE";

        String firstLine = data.split("\\R", 2)[0].trim();

        if (firstLine.startsWith("GET ")) return "GET";
        if (firstLine.startsWith("POST ")) return "POST";
        if (firstLine.startsWith("PUT ")) return "PUT";
        if (firstLine.startsWith("DELETE ")) return "DELETE";
        if (firstLine.startsWith("PATCH ")) return "PATCH";
        if (firstLine.startsWith("HEAD ")) return "HEAD";
        if (firstLine.startsWith("OPTIONS ")) return "OPTIONS";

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

    private boolean looksLikeHttpSample(SampleResult result) {
        if (result == null) {
            return false;
        }
        String requestData = safe(result.getSamplerData());
        if (requestData.isBlank()) {
            return false;
        }
        String firstLine = requestData.split("\\R", 2)[0].trim().toUpperCase();
        return firstLine.startsWith("GET ")
                || firstLine.startsWith("POST ")
                || firstLine.startsWith("PUT ")
                || firstLine.startsWith("DELETE ")
                || firstLine.startsWith("PATCH ")
                || firstLine.startsWith("HEAD ")
                || firstLine.startsWith("OPTIONS ");
    }

    private Map<String, String> extractParameters(HTTPSamplerProxy sampler) {
        Map<String, String> params = new LinkedHashMap<>();

        Arguments arguments = sampler.getArguments();
        if (arguments == null) {
            return params;
        }

        for (JMeterProperty property : arguments) {
            Object value = property.getObjectValue();
            if (value instanceof Argument) {
                Argument arg = (Argument) value;
                String key = safe(arg.getName());
                String val = safe(arg.getValue());

                if (!key.isBlank()) {
                    params.put(key, val);
                }
            }
        }

        return params;
    }

    private Map<String, String> extractQueryPairs(String url) {
        Map<String, String> queryPairs = new LinkedHashMap<>();

        if (url == null || url.isBlank()) {
            return queryPairs;
        }

        try {
            URI uri = new URI(url);
            String query = uri.getQuery();

            if (query == null || query.isBlank()) {
                return queryPairs;
            }

            String[] pairs = query.split("&");
            for (String pair : pairs) {
                if (pair == null || pair.isBlank()) {
                    continue;
                }

                String[] kv = pair.split("=", 2);
                String key = decode(kv[0]);
                String value = kv.length > 1 ? decode(kv[1]) : "";

                if (!key.isBlank()) {
                    queryPairs.put(key, value);
                }
            }
        } catch (Exception ignored) {
        }

        return queryPairs;
    }

    private Map<String, String> extractBodyPairs(HTTPSamplerProxy sampler) {
        Map<String, String> bodyPairs = new LinkedHashMap<>();

        String method = safe(sampler.getMethod()).toUpperCase();
        if (!("POST".equals(method) || "PUT".equals(method) || "PATCH".equals(method) || "DELETE".equals(method))) {
            return bodyPairs;
        }

        Arguments arguments = sampler.getArguments();
        if (arguments == null) {
            return bodyPairs;
        }

        for (JMeterProperty property : arguments) {
            Object value = property.getObjectValue();
            if (value instanceof Argument) {
                Argument arg = (Argument) value;
                String key = safe(arg.getName());
                String val = safe(arg.getValue());

                if (!key.isBlank()) {
                    bodyPairs.put(key, val);
                }
            }
        }

        return bodyPairs;
    }

    private Map<String, String> extractBodyPairsFromSamplerData(String requestData) {
        Map<String, String> bodyPairs = new LinkedHashMap<>();

        String data = safe(requestData);
        if (data.isBlank()) {
            return bodyPairs;
        }

        String body = extractBodyByBlankLine(data);
        if (body.isBlank()) {
            body = extractBodyByDataSection(data);
        }
        if (body.isBlank()) {
            return bodyPairs;
        }

        // Strip any leading "POST data:", "PUT data:", etc. label that
        // extractBodyByBlankLine may have included in the captured body.
        body = body.replaceFirst("(?i)^(post|put|patch|delete)\\s+data:\\s*\\R?", "").trim();
        if (body.isBlank()) {
            return bodyPairs;
        }

        String[] pairs = body.split("&");
        for (String pair : pairs) {
            if (pair == null || pair.isBlank()) {
                continue;
            }

            String[] kv = pair.split("=", 2);
            String key = decode(kv[0]);
            String value = kv.length > 1 ? decode(kv[1]) : "";

            if (!key.isBlank()) {
                bodyPairs.put(key, value);
            }
        }

        return bodyPairs;
    }

    private String extractBodyByBlankLine(String data) {
        String[] lines = data.split("\\R");
        boolean bodyStarted = false;
        StringBuilder bodyBuilder = new StringBuilder();

        for (String line : lines) {
            if (bodyStarted) {
                if (bodyBuilder.length() > 0) {
                    bodyBuilder.append('\n');
                }
                bodyBuilder.append(line);
            } else if (line.trim().isEmpty()) {
                bodyStarted = true;
            }
        }

        return bodyBuilder.toString().trim();
    }

    private String extractBodyByDataSection(String data) {
        String[] lines = data.split("\\R");
        boolean capture = false;
        StringBuilder bodyBuilder = new StringBuilder();

        for (String line : lines) {
            String trimmed = safe(line).trim();
            String lower = trimmed.toLowerCase();

            if (!capture) {
                if (lower.equals("post data:") || lower.equals("put data:")
                        || lower.equals("patch data:") || lower.equals("request body:")) {
                    capture = true;
                }
                continue;
            }

            // Stop when next named section starts (e.g., Cookie Data:, Request Headers:)
            if (trimmed.endsWith(":") && !trimmed.contains("=") && !trimmed.contains("&")) {
                break;
            }

            if (trimmed.isBlank()) {
                if (bodyBuilder.length() > 0) {
                    break;
                }
                continue;
            }

            if (bodyBuilder.length() > 0) {
                bodyBuilder.append('\n');
            }
            bodyBuilder.append(trimmed);
        }

        return bodyBuilder.toString().trim();
    }

    private String extractBody(HTTPSamplerProxy sampler) {
        Arguments arguments = sampler.getArguments();
        if (arguments == null) {
            return "";
        }

        StringBuilder body = new StringBuilder();

        for (JMeterProperty property : arguments) {
            Object value = property.getObjectValue();
            if (value instanceof Argument) {
                Argument arg = (Argument) value;
                String key = safe(arg.getName());
                String val = safe(arg.getValue());

                if (!key.isBlank()) {
                    if (body.length() > 0) {
                        body.append("&");
                    }
                    body.append(key).append("=").append(val);
                }
            }
        }

        return body.toString();
    }

    private String buildBodyFromPairs(Map<String, String> bodyPairs) {
        if (bodyPairs == null || bodyPairs.isEmpty()) {
            return "";
        }

        StringBuilder sb = new StringBuilder();
        for (Map.Entry<String, String> entry : bodyPairs.entrySet()) {
            if (sb.length() > 0) {
                sb.append("&");
            }
            sb.append(entry.getKey()).append("=").append(entry.getValue());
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
            return URLDecoder.decode(safe(value), StandardCharsets.UTF_8);
        } catch (Exception e) {
            return safe(value);
        }
    }

    private String safe(String value) {
        return value == null ? "" : value;
    }
}