package com.example.iotsecurity.fingerprint;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;

import java.time.Instant;
import java.util.List;

public record DeviceObservation(
        @NotBlank String siteId,
        @NotBlank String mac,
        String hostname,
        String ouiVendor,
        List<String> mdnsServices,
        List<String> destinations,
        List<Integer> ports,
        String ja3,
        @NotNull Instant observedAt
) {
    public List<String> mdnsServicesOrEmpty() {
        return mdnsServices == null ? List.of() : mdnsServices;
    }

    public List<String> destinationsOrEmpty() {
        return destinations == null ? List.of() : destinations;
    }

    public List<Integer> portsOrEmpty() {
        return ports == null ? List.of() : ports;
    }
}
