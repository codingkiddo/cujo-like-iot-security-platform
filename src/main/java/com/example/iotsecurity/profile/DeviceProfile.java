package com.example.iotsecurity.profile;

import java.time.Instant;
import java.util.List;

public record DeviceProfile(
        String deviceId,
        String siteId,
        String mac,
        String deviceType,
        String deviceModel,
        int confidence,
        List<String> matchedBy,
        BehaviorProfile behaviorProfile,
        String rawArtifactS3Key,
        String learnedProfileS3Key,
        Instant firstSeen,
        Instant lastSeen
) {
}
