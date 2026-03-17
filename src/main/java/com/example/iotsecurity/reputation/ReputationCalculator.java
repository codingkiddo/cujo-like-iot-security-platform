package com.example.iotsecurity.reputation;

import com.example.iotsecurity.fingerprint.DeviceObservation;
import com.example.iotsecurity.fingerprint.FingerprintResult;
import com.example.iotsecurity.profile.DeviceProfile;
import com.example.iotsecurity.urlreputation.UrlReputationResult;
import com.example.iotsecurity.urlreputation.UrlVerdict;
import org.springframework.stereotype.Component;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

@Component
public class ReputationCalculator {

    public ReputationResult calculate(
            String deviceId,
            Optional<DeviceProfile> existingProfile,
            DeviceObservation observation,
            FingerprintResult fingerprintResult,
            List<UrlReputationResult> urlVerdicts
    ) {
        List<String> reasons = new ArrayList<>();

        int fingerprintConfidence = Math.max(0, Math.min(100, fingerprintResult.confidence()));
        int behaviorConformity = 100;
        int urlScore = 80;
        int stabilityHistory = existingProfile.isPresent() ? 85 : 60;
        int environmentConsistency = 80;

        if (existingProfile.isPresent()) {
            DeviceProfile profile = existingProfile.get();

            for (String destination : observation.destinationsOrEmpty()) {
                if (!profile.behaviorProfile().allowedDestinations().contains(destination)) {
                    behaviorConformity -= 15;
                    reasons.add("new_destination:" + destination);
                }
            }

            for (Integer port : observation.portsOrEmpty()) {
                if (!profile.behaviorProfile().allowedPorts().contains(port)) {
                    behaviorConformity -= 10;
                    reasons.add("new_port:" + port);
                }
            }

            if (observation.ja3() != null
                    && !observation.ja3().isBlank()
                    && !profile.behaviorProfile().allowedJa3().contains(observation.ja3())) {
                behaviorConformity -= 15;
                reasons.add("new_ja3");
            }
        } else {
            reasons.add("new_device");
        }

        for (UrlReputationResult result : urlVerdicts) {
            if (result.verdict() == UrlVerdict.PHISHING) {
                urlScore = Math.min(urlScore, 10);
                reasons.add("phishing_url:" + result.hostname());
            } else if (result.verdict() == UrlVerdict.MALWARE) {
                urlScore = Math.min(urlScore, 0);
                reasons.add("malware_url:" + result.hostname());
            } else if (result.verdict() == UrlVerdict.SUSPICIOUS) {
                urlScore = Math.min(urlScore, 40);
                reasons.add("suspicious_url:" + result.hostname());
            }
        }

        behaviorConformity = clamp(behaviorConformity);
        urlScore = clamp(urlScore);

        int score = (int) Math.round(
                0.30 * fingerprintConfidence +
                0.25 * behaviorConformity +
                0.20 * urlScore +
                0.15 * stabilityHistory +
                0.10 * environmentConsistency
        );

        DeviceRiskState state = toState(score, urlVerdicts);
        if (existingProfile.isEmpty() && state == DeviceRiskState.TRUSTED) {
            state = DeviceRiskState.MONITOR;
        }
        return new ReputationResult(deviceId, score, state, reasons, Instant.now());
    }

    private int clamp(int value) {
        return Math.max(0, Math.min(100, value));
    }

    private DeviceRiskState toState(int score, List<UrlReputationResult> urlVerdicts) {
        boolean severeUrl = urlVerdicts.stream().anyMatch(v ->
                v.verdict() == UrlVerdict.MALWARE || v.verdict() == UrlVerdict.PHISHING
        );

        if (severeUrl || score < 40) {
            return DeviceRiskState.QUARANTINED;
        }
        if (score < 60) {
            return DeviceRiskState.RESTRICTED;
        }
        if (score < 80) {
            return DeviceRiskState.MONITOR;
        }
        return DeviceRiskState.TRUSTED;
    }
}
