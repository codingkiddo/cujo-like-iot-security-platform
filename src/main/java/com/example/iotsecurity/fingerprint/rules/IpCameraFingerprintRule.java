package com.example.iotsecurity.fingerprint.rules;

import com.example.iotsecurity.fingerprint.AbstractFingerprintRule;
import com.example.iotsecurity.fingerprint.DeviceObservation;
import com.example.iotsecurity.fingerprint.FingerprintRuleDescriptor;
import com.example.iotsecurity.fingerprint.RuleMatch;
import org.springframework.stereotype.Component;

import java.util.List;
import java.util.Optional;

@Component
public class IpCameraFingerprintRule extends AbstractFingerprintRule {

    @Override
    public Optional<RuleMatch> match(DeviceObservation observation) {
        int score = 0;
        List<String> matchedBy = mutableMatchedBy();

        if (containsIgnoreCase(observation.ouiVendor(), "Axis")
                || containsIgnoreCase(observation.ouiVendor(), "Hikvision")
                || containsIgnoreCase(observation.ouiVendor(), "Dahua")) {
            score += 25;
            matchedBy.add("ouiVendor");
        }

        if (listContainsIgnoreCase(observation.mdnsServicesOrEmpty(), "_rtsp._tcp.local")) {
            score += 30;
            matchedBy.add("mdnsServices");
        }

        if (listContainsPort(observation.portsOrEmpty(), 554)) {
            score += 20;
            matchedBy.add("ports:554");
        }

        if (observation.destinationsOrEmpty().stream().anyMatch(d -> d != null && d.contains("camera"))) {
            score += 10;
            matchedBy.add("destinations");
        }

        if (containsIgnoreCase(observation.hostname(), "cam")) {
            score += 10;
            matchedBy.add("hostname");
        }

        return buildMatch(
                "camera-axis-rtsp",
                "Axis camera via OUI + RTSP",
                "IP_CAMERA",
                "Generic Camera",
                score,
                matchedBy
        );
    }

    @Override
    public FingerprintRuleDescriptor descriptor() {
        return new FingerprintRuleDescriptor(
                "camera-axis-rtsp",
                "Axis camera via OUI + RTSP",
                "IP_CAMERA",
                95
        );
    }
}
