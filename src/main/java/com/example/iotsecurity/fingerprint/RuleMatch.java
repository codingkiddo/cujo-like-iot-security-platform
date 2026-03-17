package com.example.iotsecurity.fingerprint;

import java.util.List;

public record RuleMatch(
        String ruleId,
        String ruleName,
        String deviceType,
        String deviceModel,
        int score,
        List<String> matchedBy
) {
}
