package com.example.iotsecurity.fingerprint;

import java.util.List;

public record FingerprintResult(
        String deviceType,
        String deviceModel,
        int confidence,
        List<String> matchedBy
) {
}
