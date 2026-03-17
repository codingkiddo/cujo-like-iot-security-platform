package com.example.iotsecurity.fingerprint.rules;

import com.example.iotsecurity.fingerprint.AbstractFingerprintRule;
import com.example.iotsecurity.fingerprint.DeviceObservation;
import com.example.iotsecurity.fingerprint.FingerprintRuleDescriptor;
import com.example.iotsecurity.fingerprint.RuleMatch;
import org.springframework.stereotype.Component;

import java.util.List;
import java.util.Optional;

@Component
public class RouterFingerprintRule extends AbstractFingerprintRule {

    @Override
    public Optional<RuleMatch> match(DeviceObservation observation) {
        int score = 0;
        List<String> matchedBy = mutableMatchedBy();

        if (containsIgnoreCase(observation.hostname(), "router")
                || containsIgnoreCase(observation.hostname(), "gateway")) {
            score += 25;
            matchedBy.add("hostname");
        }

        if (containsIgnoreCase(observation.ouiVendor(), "Cisco")
                || containsIgnoreCase(observation.ouiVendor(), "TP-Link")
                || containsIgnoreCase(observation.ouiVendor(), "Netgear")
                || containsIgnoreCase(observation.ouiVendor(), "MikroTik")) {
            score += 25;
            matchedBy.add("ouiVendor");
        }

        if (listContainsPort(observation.portsOrEmpty(), 53)) {
            score += 10;
            matchedBy.add("ports:53");
        }

        if (listContainsPort(observation.portsOrEmpty(), 67) || listContainsPort(observation.portsOrEmpty(), 68)) {
            score += 20;
            matchedBy.add("ports:dhcp");
        }

        if (listContainsPort(observation.portsOrEmpty(), 1900)) {
            score += 10;
            matchedBy.add("ports:ssdp");
        }

        return buildMatch(
                "router-generic",
                "Generic router rule",
                "ROUTER",
                "Generic Router",
                score,
                matchedBy
        );
    }

    @Override
    public FingerprintRuleDescriptor descriptor() {
        return new FingerprintRuleDescriptor(
                "router-generic",
                "Generic router rule",
                "ROUTER",
                90
        );
    }
}
