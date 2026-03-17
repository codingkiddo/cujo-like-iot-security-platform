package com.example.iotsecurity.urlreputation;

import java.time.Instant;

public record UrlReputationResult(
        String input,
        String hostname,
        UrlVerdict verdict,
        String source,
        int confidence,
        Instant checkedAt
) {
}
