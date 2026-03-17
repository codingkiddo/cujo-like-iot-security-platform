package com.example.iotsecurity.fingerprint;

import org.springframework.stereotype.Service;

import java.util.List;

@Service
public class FingerprintService {

    private final RuleMatcher ruleMatcher;

    public FingerprintService(RuleMatcher ruleMatcher) {
        this.ruleMatcher = ruleMatcher;
    }

    public FingerprintResult fingerprint(DeviceObservation observation) {
        return ruleMatcher.findBestMatch(observation)
                .map(match -> new FingerprintResult(
                        match.deviceType(),
                        match.deviceModel(),
                        match.score(),
                        match.matchedBy()
                ))
                .orElseGet(() -> new FingerprintResult(
                        "UNKNOWN",
                        "Unknown Device",
                        0,
                        List.of()
                ));
    }

    public List<RuleMatch> findAllMatches(DeviceObservation observation) {
        return ruleMatcher.findAllMatches(observation);
    }

    public List<FingerprintRuleDescriptor> listRules() {
        return ruleMatcher.descriptors();
    }
}
