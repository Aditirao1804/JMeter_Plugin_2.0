package com.aditi.aijmeter.gui;

import com.aditi.aijmeter.element.AiCorrelationListener;
import org.apache.jmeter.gui.util.MenuFactory;
import org.apache.jmeter.gui.util.VerticalPanel;
import org.apache.jmeter.testelement.TestElement;
import org.apache.jmeter.visualizers.gui.AbstractListenerGui;

import javax.swing.BorderFactory;
import javax.swing.JLabel;
import java.awt.BorderLayout;
import java.util.Collection;
import java.util.List;

public class AiCorrelationListenerGui extends AbstractListenerGui {

    private static final long serialVersionUID = 1L;

    public AiCorrelationListenerGui() {
        initGui();
    }

    @Override
    public String getStaticLabel() {
        return "AI Correlation Listener";
    }

    @Override
    public String getLabelResource() {
        return null;
    }

    @Override
    public TestElement createTestElement() {
        AiCorrelationListener listener = new AiCorrelationListener();
        modifyTestElement(listener);
        return listener;
    }

    @Override
    public void modifyTestElement(TestElement element) {
        configureTestElement(element);
    }

    @Override
    public void configure(TestElement element) {
        super.configureTestElement(element);
    }

    @Override
    public void clearGui() {
        super.clearGui();
    }

    @Override
    public Collection<String> getMenuCategories() {
        return List.of(MenuFactory.LISTENERS);
    }

    private void initGui() {
        setLayout(new BorderLayout(0, 5));
        setBorder(BorderFactory.createTitledBorder(BorderFactory.createEtchedBorder(), getStaticLabel()));

        VerticalPanel panel = new VerticalPanel();
        panel.add(new JLabel("This listener captures runtime HTTP sampler data."));
        panel.add(new JLabel("No configuration is required."));

        add(panel, BorderLayout.CENTER);
    }
}