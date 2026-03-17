package com.example.iotsecurity.reputation;

import com.example.iotsecurity.fingerprint.DeviceObservation;
import com.example.iotsecurity.fingerprint.FingerprintResult;
import com.example.iotsecurity.profile.BehaviorProfile;
import com.example.iotsecurity.profile.DeviceProfile;
import com.example.iotsecurity.urlreputation.UrlReputationResult;
import com.example.iotsecurity.urlreputation.UrlVerdict;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.List;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;

class ReputationCalculatorTest {

    private final ReputationCalculator calculator = new ReputationCalculator();

    @Test
    void shouldMarkNewDeviceAsMonitorWhenSignalsAreNormal() {
        DeviceObservation observation = new DeviceObservation(
                "home-001",
                "AA:BB:CC:DD:EE:FF",
                "cam-x2",
                "Axis",
                List.of("_rtsp._tcp.local"),
                List.of("api.vendor.com"),
                List.of(443, 554),
                "ja3-1",
                Instant.parse("2026-03-17T10:15:00Z")
        );

        FingerprintResult fingerprint = new FingerprintResult("IP_CAMERA", "Cam-X2", 90, List.of("ouiVendor"));

        ReputationResult result = calculator.calculate(
                "home-001#AA:BB:CC:DD:EE:FF",
                Optional.empty(),
                observation,
                fingerprint,
                List.of()
        );

        assertThat(result.state()).isEqualTo(DeviceRiskState.MONITOR);
        assertThat(result.score()).isGreaterThanOrEqualTo(70);
        assertThat(result.reasons()).contains("new_device");
    }

    @Test
    void shouldQuarantineDeviceWhenPhishingUrlIsSeen() {
        DeviceObservation observation = new DeviceObservation(
                "home-001",
                "AA:BB:CC:DD:EE:FF",
                "cam-x2",
                "Axis",
                List.of("_rtsp._tcp.local"),
                List.of("verify-account-login-security.example"),
                List.of(443),
                "ja3-1",
                Instant.parse("2026-03-17T10:15:00Z")
        );

        FingerprintResult fingerprint = new FingerprintResult("IP_CAMERA", "Cam-X2", 85, List.of("ouiVendor"));
        UrlReputationResult phishing = new UrlReputationResult(
                "https://verify-account-login-security.example",
                "verify-account-login-security.example",
                UrlVerdict.PHISHING,
                "HEURISTIC",
                92,
                Instant.now()
        );

        ReputationResult result = calculator.calculate(
                "home-001#AA:BB:CC:DD:EE:FF",
                Optional.empty(),
                observation,
                fingerprint,
                List.of(phishing)
        );

        assertThat(result.state()).isEqualTo(DeviceRiskState.QUARANTINED);
        assertThat(result.reasons()).contains("phishing_url:verify-account-login-security.example");
    }

    @Test
    void shouldPenalizeBehaviorDriftAgainstExistingProfile() {
        DeviceProfile existing = new DeviceProfile(
                "home-001#AA:BB:CC:DD:EE:FF",
                "home-001",
                "AA:BB:CC:DD:EE:FF",
                "IP_CAMERA",
                "Cam-X2",
                90,
                List.of("ouiVendor"),
                new BehaviorProfile(
                        List.of("api.vendor.com"),
                        List.of(443, 554),
                        List.of("ja3-1")
                ),
                "raw-key",
                "learned-key",
                Instant.parse("2026-03-16T10:15:00Z"),
                Instant.parse("2026-03-16T10:16:00Z")
        );

        DeviceObservation observation = new DeviceObservation(
                "home-001",
                "AA:BB:CC:DD:EE:FF",
                "cam-x2",
                "Axis",
                List.of("_rtsp._tcp.local"),
                List.of("evil.example"),
                List.of(443, 9001),
                "ja3-2",
                Instant.parse("2026-03-17T10:15:00Z")
        );

        FingerprintResult fingerprint = new FingerprintResult("IP_CAMERA", "Cam-X2", 90, List.of("ouiVendor"));

        ReputationResult result = calculator.calculate(
                existing.deviceId(),
                Optional.of(existing),
                observation,
                fingerprint,
                List.of()
        );

        assertThat(result.reasons()).contains("new_destination:evil.example", "new_port:9001", "new_ja3");
        assertThat(result.score()).isLessThan(80);
    }
}
