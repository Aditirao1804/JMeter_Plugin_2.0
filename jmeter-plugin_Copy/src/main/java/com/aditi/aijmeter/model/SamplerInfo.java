package com.aditi.aijmeter.model;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;

public class SamplerInfo {

    private final String name;
    private final String method;
    private final String url;
    private final Map<String, String> parameters;
    private final Map<String, String> queryPairs;
    private final Map<String, String> bodyPairs;
    private final String body;
    private final String requestData;
    private final String responseBody;
    private final String responseHeaders;

    public SamplerInfo(String name,
                       String method,
                       String url,
                       Map<String, String> parameters,
                       Map<String, String> queryPairs,
                       Map<String, String> bodyPairs,
                       String body,
                       String requestData,
                       String responseBody,
                       String responseHeaders) {
        this.name = name != null ? name : "";
        this.method = method != null ? method : "";
        this.url = url != null ? url : "";
        this.parameters = parameters != null ? new LinkedHashMap<>(parameters) : new LinkedHashMap<>();
        this.queryPairs = queryPairs != null ? new LinkedHashMap<>(queryPairs) : new LinkedHashMap<>();
        this.bodyPairs = bodyPairs != null ? new LinkedHashMap<>(bodyPairs) : new LinkedHashMap<>();
        this.body = body != null ? body : "";
        this.requestData = requestData != null ? requestData : "";
        this.responseBody = responseBody != null ? responseBody : "";
        this.responseHeaders = responseHeaders != null ? responseHeaders : "";
    }

    // Backward-compatible constructor (no response headers)
    public SamplerInfo(String name,
                       String method,
                       String url,
                       Map<String, String> parameters,
                       Map<String, String> queryPairs,
                       Map<String, String> bodyPairs,
                       String body,
                       String requestData,
                       String responseBody) {
        this(name, method, url, parameters, queryPairs, bodyPairs, body, requestData, responseBody, "");
    }

    public String getName() {
        return name;
    }

    public String getMethod() {
        return method;
    }

    public String getUrl() {
        return url;
    }

    public Map<String, String> getParameters() {
        return Collections.unmodifiableMap(parameters);
    }

    public Map<String, String> getQueryPairs() {
        return Collections.unmodifiableMap(queryPairs);
    }

    public Map<String, String> getBodyPairs() {
        return Collections.unmodifiableMap(bodyPairs);
    }

    public String getBody() {
        return body;
    }

    public String getRequestData() {
        return requestData;
    }

    public String getResponseBody() {
        return responseBody;
    }

    public String getResponseHeaders() {
        return responseHeaders;
    }

    public Map<String, String> getAllInputs() {
        Map<String, String> allInputs = new LinkedHashMap<>();
        allInputs.putAll(parameters);
        allInputs.putAll(queryPairs);
        allInputs.putAll(bodyPairs);
        return allInputs;
    }
}