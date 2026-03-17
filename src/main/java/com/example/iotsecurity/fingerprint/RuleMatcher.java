package com.example.iotsecurity.fingerprint;

import org.springframework.stereotype.Component;

import java.util.Comparator;
import java.util.List;
import java.util.Optional;

@Component
public class RuleMatcher {

    private final List<FingerprintRule> rules;

    public RuleMatcher(List<FingerprintRule> rules) {
        this.rules = List.copyOf(rules);
    }

    public List<RuleMatch> findAllMatches(DeviceObservation observation) {
        return rules.stream()
                .map(rule -> rule.match(observation))
                .flatMap(Optional::stream)
                .sorted(Comparator.comparingInt(RuleMatch::score).reversed())
                .toList();
    }

    public Optional<RuleMatch> findBestMatch(DeviceObservation observation) {
        return findAllMatches(observation).stream().findFirst();
    }

    public List<FingerprintRuleDescriptor> descriptors() {
        return rules.stream()
                .map(FingerprintRule::descriptor)
                .sorted(Comparator.comparing(FingerprintRuleDescriptor::ruleId))
                .toList();
    }
}
