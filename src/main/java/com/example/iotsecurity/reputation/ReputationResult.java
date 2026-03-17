package com.example.iotsecurity.reputation;

import java.time.Instant;
import java.util.List;

public record ReputationResult(
        String deviceId,
        int score,
        DeviceRiskState state,
        List<String> reasons,
        Instant updatedAt
) {
}
