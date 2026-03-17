package com.example.iotsecurity.profile;

import java.util.List;

public record BehaviorProfile(
        List<String> allowedDestinations,
        List<Integer> allowedPorts,
        List<String> allowedJa3
) {
}
