package com.example.iotsecurity.policy;

import com.example.iotsecurity.reputation.DeviceRiskState;
import com.example.iotsecurity.reputation.ReputationResult;
import com.example.iotsecurity.urlreputation.UrlReputationResult;
import com.example.iotsecurity.urlreputation.UrlVerdict;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

class PolicyEngineTest {

    private final PolicyEngine policyEngine = new PolicyEngine();

    @Test
    void shouldBlockUrlForPhishingVerdict() {
        ReputationResult reputationResult = new ReputationResult(
                "home-001#AA:BB",
                70,
                DeviceRiskState.MONITOR,
                List.of("phishing_url:bad.example"),
                Instant.now()
        );

        UrlReputationResult urlVerdict = new UrlReputationResult(
                "https://bad.example",
                "bad.example",
                UrlVerdict.PHISHING,
                "HEURISTIC",
                90,
                Instant.now()
        );

        PolicyDecision decision = policyEngine.evaluate("home-001#AA:BB", reputationResult, List.of(urlVerdict));

        assertThat(decision.action()).isEqualTo(PolicyAction.BLOCK_URL);
    }

    @Test
    void shouldQuarantineWhenDeviceStateIsQuarantined() {
        ReputationResult reputationResult = new ReputationResult(
                "home-001#AA:BB",
                35,
                DeviceRiskState.QUARANTINED,
                List.of("malware_url:evil.example"),
                Instant.now()
        );

        PolicyDecision decision = policyEngine.evaluate("home-001#AA:BB", reputationResult, List.of());

        assertThat(decision.action()).isEqualTo(PolicyAction.QUARANTINE);
    }

    @Test
    void shouldAllowWithLoggingForTrustedButNotPerfectScore() {
        ReputationResult reputationResult = new ReputationResult(
                "home-001#AA:BB",
                90,
                DeviceRiskState.TRUSTED,
                List.of(),
                Instant.now()
        );

        PolicyDecision decision = policyEngine.evaluate("home-001#AA:BB", reputationResult, List.of());

        assertThat(decision.action()).isEqualTo(PolicyAction.ALLOW_WITH_LOGGING);
    }

    @Test
    void shouldAllowForHighestTrustedScore() {
        ReputationResult reputationResult = new ReputationResult(
                "home-001#AA:BB",
                95,
                DeviceRiskState.TRUSTED,
                List.of(),
                Instant.now()
        );

        PolicyDecision decision = policyEngine.evaluate("home-001#AA:BB", reputationResult, List.of());

        assertThat(decision.action()).isEqualTo(PolicyAction.ALLOW);
    }
}
