package com.example.iotsecurity.policy;

import com.example.iotsecurity.reputation.DeviceRiskState;
import com.example.iotsecurity.reputation.ReputationResult;
import com.example.iotsecurity.urlreputation.UrlReputationResult;
import com.example.iotsecurity.urlreputation.UrlVerdict;
import org.springframework.stereotype.Component;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;

@Component
public class PolicyEngine {

    public PolicyDecision evaluate(String deviceId, ReputationResult reputationResult, List<UrlReputationResult> urlVerdicts) {
        List<String> reasons = new ArrayList<>(reputationResult.reasons());

        boolean severeUrl = urlVerdicts.stream().anyMatch(v ->
                v.verdict() == UrlVerdict.MALWARE || v.verdict() == UrlVerdict.PHISHING
        );

        PolicyAction action;
        if (severeUrl) {
            action = PolicyAction.BLOCK_URL;
        } else if (reputationResult.state() == DeviceRiskState.QUARANTINED) {
            action = PolicyAction.QUARANTINE;
        } else if (reputationResult.state() == DeviceRiskState.RESTRICTED) {
            action = PolicyAction.RESTRICT;
        } else if (reputationResult.state() == DeviceRiskState.MONITOR) {
            action = PolicyAction.MONITOR;
        } else if (reputationResult.score() < 95) {
            action = PolicyAction.ALLOW_WITH_LOGGING;
        } else {
            action = PolicyAction.ALLOW;
        }

        return new PolicyDecision(deviceId, action, reputationResult.score(), reasons, Instant.now());
    }
}
