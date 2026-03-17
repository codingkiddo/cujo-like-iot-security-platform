package com.example.iotsecurity.ingestion;

import com.example.iotsecurity.policy.PolicyAction;
import com.example.iotsecurity.reputation.DeviceRiskState;
import com.example.iotsecurity.urlreputation.UrlReputationResult;

import java.util.List;

public record ObservationProcessingResult(
        String siteId,
        String mac,
        String deviceType,
        String deviceModel,
        int confidence,
        int reputationScore,
        DeviceRiskState riskState,
        PolicyAction policyAction,
        String rawS3Key,
        String learnedProfileS3Key,
        List<UrlReputationResult> urlReputations
) {
}
