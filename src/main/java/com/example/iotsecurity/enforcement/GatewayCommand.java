package com.example.iotsecurity.enforcement;

import com.example.iotsecurity.policy.PolicyAction;

import java.util.List;

public record GatewayCommand(
        String deviceId,
        PolicyAction action,
        List<String> reasons
) {
}
