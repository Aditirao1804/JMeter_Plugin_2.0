package com.aditi.aijmeter.service;

import com.aditi.aijmeter.model.SamplerInfo;
import java.util.ArrayList;
import java.util.List;

public class RuntimeSamplerStore {

    private static final List<SamplerInfo> SAMPLERS = new ArrayList<>();

    public static synchronized void clear() {
        SAMPLERS.clear();
    }

    public static synchronized void setAll(List<SamplerInfo> samplers) {
        SAMPLERS.clear();
        if (samplers != null) {
            SAMPLERS.addAll(samplers);
        }
    }

    public static synchronized List<SamplerInfo> getAll() {
        return new ArrayList<>(SAMPLERS);
    }
}