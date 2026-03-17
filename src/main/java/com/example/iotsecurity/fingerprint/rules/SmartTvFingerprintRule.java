package com.example.iotsecurity.fingerprint.rules;

import com.example.iotsecurity.fingerprint.AbstractFingerprintRule;
import com.example.iotsecurity.fingerprint.DeviceObservation;
import com.example.iotsecurity.fingerprint.FingerprintRuleDescriptor;
import com.example.iotsecurity.fingerprint.RuleMatch;
import org.springframework.stereotype.Component;

import java.util.List;
import java.util.Optional;

@Component
public class SmartTvFingerprintRule extends AbstractFingerprintRule {

    @Override
    public Optional<RuleMatch> match(DeviceObservation observation) {
        int score = 0;
        List<String> matchedBy = mutableMatchedBy();

        if (containsIgnoreCase(observation.ouiVendor(), "Samsung")
                || containsIgnoreCase(observation.ouiVendor(), "LG")
                || containsIgnoreCase(observation.ouiVendor(), "Sony")) {
            score += 20;
            matchedBy.add("ouiVendor");
        }

        if (listContainsIgnoreCase(observation.mdnsServicesOrEmpty(), "_googlecast._tcp.local")
                || listContainsIgnoreCase(observation.mdnsServicesOrEmpty(), "_airplay._tcp.local")) {
            score += 35;
            matchedBy.add("mdnsServices");
        }

        if (containsIgnoreCase(observation.hostname(), "tv")) {
            score += 15;
            matchedBy.add("hostname");
        }

        if (observation.destinationsOrEmpty().stream().anyMatch(d -> d != null &&
                (d.contains("netflix") || d.contains("youtube") || d.contains("samsung")))) {
            score += 20;
            matchedBy.add("destinations");
        }

        return buildMatch(
                "smart-tv-generic",
                "Generic smart TV rule",
                "SMART_TV",
                "Generic Smart TV",
                score,
                matchedBy
        );
    }

    @Override
    public FingerprintRuleDescriptor descriptor() {
        return new FingerprintRuleDescriptor(
                "smart-tv-generic",
                "Generic smart TV rule",
                "SMART_TV",
                90
        );
    }
}
