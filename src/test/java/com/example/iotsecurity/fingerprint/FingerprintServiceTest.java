package com.example.iotsecurity.fingerprint;

import com.example.iotsecurity.fingerprint.rules.IpCameraFingerprintRule;
import com.example.iotsecurity.fingerprint.rules.PrinterFingerprintRule;
import com.example.iotsecurity.fingerprint.rules.RouterFingerprintRule;
import com.example.iotsecurity.fingerprint.rules.SmartTvFingerprintRule;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

class FingerprintServiceTest {

    private final FingerprintService service = new FingerprintService(new RuleMatcher(List.of(
            new IpCameraFingerprintRule(),
            new PrinterFingerprintRule(),
            new SmartTvFingerprintRule(),
            new RouterFingerprintRule()
    )));

    @Test
    void shouldClassifyCamera() {
        DeviceObservation observation = new DeviceObservation(
                "home-001",
                "AA:BB:CC:DD:EE:FF",
                "cam-x2-7f91",
                "Axis",
                List.of("_rtsp._tcp.local"),
                List.of("api.vendor-camera.com", "time.vendor.net"),
                List.of(123, 443, 554),
                "771,4865-4866-4867",
                Instant.now()
        );

        FingerprintResult result = service.fingerprint(observation);

        assertThat(result.deviceType()).isEqualTo("IP_CAMERA");
        assertThat(result.confidence()).isGreaterThanOrEqualTo(60);
        assertThat(result.matchedBy()).contains("ouiVendor", "mdnsServices", "ports:554");
    }

    @Test
    void shouldClassifyPrinter() {
        DeviceObservation observation = new DeviceObservation(
                "home-001",
                "11:22:33:44:55:66",
                "printer-office",
                "HP",
                List.of(),
                List.of("print.hpcloud.example"),
                List.of(631, 9100),
                null,
                Instant.now()
        );

        FingerprintResult result = service.fingerprint(observation);

        assertThat(result.deviceType()).isEqualTo("PRINTER");
        assertThat(result.matchedBy()).contains("ouiVendor", "hostname", "ports:9100");
    }

    @Test
    void shouldReturnUnknownWhenNoRulesMatch() {
        DeviceObservation observation = new DeviceObservation(
                "home-001",
                "66:55:44:33:22:11",
                "mystery-device",
                "UnknownVendor",
                List.of(),
                List.of("random.example"),
                List.of(1111),
                null,
                Instant.now()
        );

        FingerprintResult result = service.fingerprint(observation);

        assertThat(result.deviceType()).isEqualTo("UNKNOWN");
        assertThat(result.confidence()).isZero();
        assertThat(result.matchedBy()).isEmpty();
    }

    @Test
    void shouldExposeDescriptorsSortedByRuleId() {
        List<FingerprintRuleDescriptor> descriptors = service.listRules();

        assertThat(descriptors).extracting(FingerprintRuleDescriptor::ruleId)
                .containsExactly(
                        "camera-axis-rtsp",
                        "printer-generic",
                        "router-generic",
                        "smart-tv-generic"
                );
    }
}
