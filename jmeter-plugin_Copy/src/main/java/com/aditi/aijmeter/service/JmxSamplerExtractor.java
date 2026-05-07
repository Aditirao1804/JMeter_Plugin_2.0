package com.aditi.aijmeter.service;

import com.aditi.aijmeter.model.SamplerInfo;
import org.w3c.dom.*;
import javax.xml.parsers.DocumentBuilder;
import javax.xml.parsers.DocumentBuilderFactory;
import java.io.File;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.*;

public class JmxSamplerExtractor {
    public static List<SamplerInfo> extractSamplers(File jmxFile) throws Exception {
        List<SamplerInfo> samplers = new ArrayList<>();
        DocumentBuilderFactory dbFactory = DocumentBuilderFactory.newInstance();
        DocumentBuilder dBuilder = dbFactory.newDocumentBuilder();
        Document doc = dBuilder.parse(jmxFile);
        doc.getDocumentElement().normalize();

        NodeList samplerNodes = doc.getElementsByTagName("HTTPSamplerProxy");
        for (int i = 0; i < samplerNodes.getLength(); i++) {
            Element samplerElem = (Element) samplerNodes.item(i);
            String name = samplerElem.getAttribute("testname");
            String method = getChildElementText(samplerElem, "stringProp", "HTTPSampler.method");
            String url = buildUrl(samplerElem);
            Map<String, String> parameters = extractArguments(samplerElem, "elementProp", "HTTPsampler.Arguments");
            Map<String, String> queryPairs = parseQueryPairs(url);
            Map<String, String> bodyPairs = new LinkedHashMap<>();
            String body = getChildElementText(samplerElem, "stringProp", "Argument.value");
            String requestData = "";
            String responseBody = "";
            String responseHeaders = "";
            samplers.add(new SamplerInfo(name, method, url, parameters, queryPairs, bodyPairs, body, requestData, responseBody, responseHeaders));
        }
        return samplers;
    }

    private static String getChildElementText(Element parent, String tag, String propName) {
        NodeList children = parent.getElementsByTagName(tag);
        for (int i = 0; i < children.getLength(); i++) {
            Element child = (Element) children.item(i);
            if (child.hasAttribute("name") && child.getAttribute("name").equals(propName)) {
                return child.getTextContent();
            }
        }
        return "";
    }

    private static Map<String, String> extractArguments(Element parent, String tag, String propName) {
        Map<String, String> args = new LinkedHashMap<>();
        NodeList elements = parent.getElementsByTagName(tag);
        for (int i = 0; i < elements.getLength(); i++) {
            Element elem = (Element) elements.item(i);
            if (elem.hasAttribute("name") && elem.getAttribute("name").equals(propName)) {
                NodeList argList = elem.getElementsByTagName("elementProp");
                for (int j = 0; j < argList.getLength(); j++) {
                    Element argElem = (Element) argList.item(j);
                    if (argElem.hasAttribute("elementType") && argElem.getAttribute("elementType").equals("HTTPArgument")) {
                        String key = getChildElementText(argElem, "stringProp", "Argument.name");
                        String value = getChildElementText(argElem, "stringProp", "Argument.value");
                        args.put(key, value);
                    }
                }
            }
        }
        return args;
    }

    private static String buildUrl(Element samplerElem) {
        String protocol = getChildElementText(samplerElem, "stringProp", "HTTPSampler.protocol");
        String domain = getChildElementText(samplerElem, "stringProp", "HTTPSampler.domain");
        String port = getChildElementText(samplerElem, "stringProp", "HTTPSampler.port");
        String path = getChildElementText(samplerElem, "stringProp", "HTTPSampler.path");
        StringBuilder url = new StringBuilder();
        if (!protocol.isEmpty()) url.append(protocol).append("://");
        if (!domain.isEmpty()) url.append(domain);
        if (!port.isEmpty()) url.append(":" + port);
        if (!path.isEmpty()) url.append(path.startsWith("/") ? path : "/" + path);
        return url.toString();
    }

    private static Map<String, String> parseQueryPairs(String url) {
        Map<String, String> pairs = new LinkedHashMap<>();
        int idx = url.indexOf('?');
        if (idx < 0) return pairs;
        String query = url.substring(idx + 1);
        for (String pair : query.split("&")) {
            int eq = pair.indexOf('=');
            if (eq > 0) {
                String key = URLDecoder.decode(pair.substring(0, eq), StandardCharsets.UTF_8);
                String value = URLDecoder.decode(pair.substring(eq + 1), StandardCharsets.UTF_8);
                pairs.put(key, value);
            }
        }
        return pairs;
    }
}