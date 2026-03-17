package com.example.iotsecurity.fingerprint;

import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

public abstract class AbstractFingerprintRule implements FingerprintRule {

    protected Optional<RuleMatch> buildMatch(
            String ruleId,
            String ruleName,
            String deviceType,
            String deviceModel,
            int score,
            List<String> matchedBy
    ) {
        if (score <= 0) {
            return Optional.empty();
        }

        return Optional.of(new RuleMatch(
                ruleId,
                ruleName,
                deviceType,
                deviceModel,
                Math.min(score, 100),
                List.copyOf(matchedBy)
        ));
    }

    protected boolean containsIgnoreCase(String value, String fragment) {
        return value != null
                && fragment != null
                && value.toLowerCase().contains(fragment.toLowerCase());
    }

    protected boolean listContainsIgnoreCase(List<String> values, String target) {
        if (values == null || target == null) {
            return false;
        }
        return values.stream()
                .filter(v -> v != null)
                .anyMatch(v -> v.equalsIgnoreCase(target));
    }

    protected boolean listContainsPort(List<Integer> ports, int port) {
        return ports != null && ports.contains(port);
    }

    protected List<String> mutableMatchedBy() {
        return new ArrayList<>();
    }
}
