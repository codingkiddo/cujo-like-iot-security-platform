package com.example.iotsecurity.persistence.s3;

import com.example.iotsecurity.fingerprint.DeviceObservation;
import org.springframework.stereotype.Component;

import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;

@Component
public class S3KeyBuilder {

    private static final DateTimeFormatter DATE_FORMATTER = DateTimeFormatter.ofPattern("yyyy-MM-dd")
            .withZone(ZoneOffset.UTC);

    public String rawObservationKey(DeviceObservation observation) {
        return rawObservationKey(observation.siteId(), observation.mac(), observation.observedAt());
    }

    public String rawObservationKey(String siteId, String mac, Instant observedAt) {
        return "raw/site=" + siteId
                + "/date=" + DATE_FORMATTER.format(observedAt)
                + "/device=" + sanitize(mac)
                + "/obs-" + observedAt.toEpochMilli() + ".json";
    }

    public String learnedProfileKey(String siteId, String mac, Instant observedAt) {
        return "profiles/learned/site=" + siteId
                + "/device=" + sanitize(mac)
                + "/profile-" + observedAt.toEpochMilli() + ".json";
    }

    private String sanitize(String value) {
        return value == null ? "unknown" : value.replace(":", "-").toUpperCase();
    }
}
