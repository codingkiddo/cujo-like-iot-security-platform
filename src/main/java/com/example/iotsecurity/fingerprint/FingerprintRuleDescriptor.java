package com.example.iotsecurity.fingerprint;

public record FingerprintRuleDescriptor(
        String ruleId,
        String name,
        String deviceType,
        int maxScore
) {
}
