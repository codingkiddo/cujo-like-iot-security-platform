package com.example.iotsecurity.policy;

import java.time.Instant;
import java.util.List;

public record PolicyDecision(
        String deviceId,
        PolicyAction action,
        int score,
        List<String> reasons,
        Instant decidedAt
) {
}
