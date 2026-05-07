package com.aditi.aijmeter.element;
import com.aditi.aijmeter.gui.AiCorrelationListenerGui;
import com.aditi.aijmeter.service.RuntimeSamplerStore;
import com.aditi.aijmeter.service.SamplerCollector;
import org.apache.jmeter.reporters.AbstractListenerElement;
import org.apache.jmeter.samplers.Clearable;
import org.apache.jmeter.samplers.SampleEvent;
import org.apache.jmeter.samplers.SampleListener;
import org.apache.jmeter.testbeans.TestBean;
import org.apache.jmeter.testelement.TestStateListener;
import org.apache.jorphan.logging.LoggingManager;
import org.apache.log.Logger;

public class AiCorrelationListener extends AbstractListenerElement
        implements SampleListener, TestStateListener, Clearable, TestBean {

    private static final long serialVersionUID = 1L;
    @SuppressWarnings("deprecation")
    private static final Logger log = LoggingManager.getLoggerForClass();

    private transient SamplerCollector samplerCollector = new SamplerCollector();

    @Override
    public void sampleOccurred(SampleEvent event) {
        if (event == null || event.getResult() == null) {
            log.info("AiCorrelationListener received null event or null result");
            return;
        }

        String resultClass = event.getResult().getClass().getName();
        String sampleLabel = event.getResult().getSampleLabel();
        boolean isHttp = event.getResult() instanceof org.apache.jmeter.protocol.http.sampler.HTTPSampleResult;
        log.info("AiCorrelationListener sampleOccurred: class=" + resultClass + ", label='" + sampleLabel + "', isHttp=" + isHttp);

        if (samplerCollector == null) {
            samplerCollector = new SamplerCollector();
        }

        samplerCollector.addRuntimeSample(event.getResult());
        RuntimeSamplerStore.setAll(samplerCollector.getRuntimeSamplers());
        log.info("AiCorrelationListener captured sampler; runtime store size=" + RuntimeSamplerStore.getAll().size());
    }

    @Override
    public void sampleStarted(SampleEvent event) {
    }

    @Override
    public void sampleStopped(SampleEvent event) {
    }

    @Override
    public void testStarted() {
        resetData();
    }

    @Override
    public void testStarted(String host) {
        resetData();
    }

    @Override
    public void testEnded() {
    }

    @Override
    public void testEnded(String host) {
    }

    private void resetData() {
        RuntimeSamplerStore.clear();

        if (samplerCollector == null) {
            samplerCollector = new SamplerCollector();
        } else {
            samplerCollector.clearRuntimeSamplers();
        }
    }

    @Override
    public void clearData() {
        resetData();
    }

    public Class<?> getGuiClass() {
        return AiCorrelationListenerGui.class;
    }
}
