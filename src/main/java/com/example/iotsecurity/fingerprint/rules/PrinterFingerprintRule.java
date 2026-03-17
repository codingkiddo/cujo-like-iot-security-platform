package com.example.iotsecurity.fingerprint.rules;

import com.example.iotsecurity.fingerprint.AbstractFingerprintRule;
import com.example.iotsecurity.fingerprint.DeviceObservation;
import com.example.iotsecurity.fingerprint.FingerprintRuleDescriptor;
import com.example.iotsecurity.fingerprint.RuleMatch;
import org.springframework.stereotype.Component;

import java.util.List;
import java.util.Optional;

@Component
public class PrinterFingerprintRule extends AbstractFingerprintRule {

    @Override
    public Optional<RuleMatch> match(DeviceObservation observation) {
        int score = 0;
        List<String> matchedBy = mutableMatchedBy();

        if (containsIgnoreCase(observation.ouiVendor(), "HP")
                || containsIgnoreCase(observation.ouiVendor(), "Brother")
                || containsIgnoreCase(observation.ouiVendor(), "Canon")
                || containsIgnoreCase(observation.ouiVendor(), "Epson")) {
            score += 25;
            matchedBy.add("ouiVendor");
        }

        if (containsIgnoreCase(observation.hostname(), "printer")
                || containsIgnoreCase(observation.hostname(), "hp-")
                || containsIgnoreCase(observation.hostname(), "epson")) {
            score += 25;
            matchedBy.add("hostname");
        }

        if (listContainsPort(observation.portsOrEmpty(), 9100)) {
            score += 25;
            matchedBy.add("ports:9100");
        }

        if (listContainsPort(observation.portsOrEmpty(), 631)) {
            score += 15;
            matchedBy.add("ports:631");
        }

        if (observation.destinationsOrEmpty().stream().anyMatch(d -> d != null && d.contains("print"))) {
            score += 10;
            matchedBy.add("destinations");
        }

        return buildMatch(
                "printer-generic",
                "Generic printer rule",
                "PRINTER",
                "Generic Printer",
                score,
                matchedBy
        );
    }

    @Override
    public FingerprintRuleDescriptor descriptor() {
        return new FingerprintRuleDescriptor(
                "printer-generic",
                "Generic printer rule",
                "PRINTER",
                85
        );
    }
}
