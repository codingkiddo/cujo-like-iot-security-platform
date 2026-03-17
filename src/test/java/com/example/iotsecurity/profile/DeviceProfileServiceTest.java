package com.example.iotsecurity.profile;

import com.example.iotsecurity.fingerprint.DeviceObservation;
import com.example.iotsecurity.fingerprint.FingerprintResult;
import com.example.iotsecurity.persistence.dynamodb.DeviceProfileItem;
import com.example.iotsecurity.persistence.dynamodb.DeviceProfileRepository;
import com.example.iotsecurity.persistence.s3.ArtifactStore;
import com.example.iotsecurity.persistence.s3.S3KeyBuilder;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.time.Instant;
import java.util.List;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.*;

@ExtendWith(MockitoExtension.class)
class DeviceProfileServiceTest {

    @Mock
    private DeviceProfileRepository repository;

    @Mock
    private ArtifactStore artifactStore;

    @Mock
    private S3KeyBuilder s3KeyBuilder;

    @InjectMocks
    private DeviceProfileService service;

    @Test
    void shouldCreateNewProfileAndPersistLearnedProfile() {
        Instant observedAt = Instant.parse("2026-03-17T10:15:00Z");
        DeviceObservation observation = new DeviceObservation(
                "home-001",
                "aa:bb:cc:dd:ee:ff",
                "cam-x2",
                "Axis",
                List.of("_rtsp._tcp.local"),
                List.of("api.vendor.com", "time.vendor.net"),
                List.of(123, 443, 554),
                "ja3-1",
                observedAt
        );
        FingerprintResult fingerprint = new FingerprintResult("IP_CAMERA", "Cam-X2", 91, List.of("ouiVendor"));

        when(s3KeyBuilder.learnedProfileKey("home-001", "aa:bb:cc:dd:ee:ff", observedAt))
                .thenReturn("profiles/learned/home-001/device-AA-BB/profile-1.json");
        when(artifactStore.putJson(eq("profiles/learned/home-001/device-AA-BB/profile-1.json"), any()))
                .thenReturn("s3://iot/profiles/learned/home-001/device-AA-BB/profile-1.json");

        DeviceProfile result = service.upsert(Optional.empty(), observation, fingerprint, "s3://iot/raw/raw-1.json");

        assertThat(result.deviceType()).isEqualTo("IP_CAMERA");
        assertThat(result.behaviorProfile().allowedDestinations()).containsExactly("api.vendor.com", "time.vendor.net");
        assertThat(result.behaviorProfile().allowedPorts()).containsExactly(123, 443, 554);
        assertThat(result.behaviorProfile().allowedJa3()).containsExactly("ja3-1");
        assertThat(result.learnedProfileS3Key()).isEqualTo("profiles/learned/home-001/device-AA-BB/profile-1.json");

        verify(artifactStore).putJson(eq("profiles/learned/home-001/device-AA-BB/profile-1.json"), any(BehaviorProfile.class));
        verify(repository).save(any(DeviceProfileItem.class));
    }

    @Test
    void shouldMergeExistingBehaviorWithoutDuplicates() {
        Instant observedAt = Instant.parse("2026-03-17T10:15:00Z");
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
                "raw-0",
                "learned-0",
                Instant.parse("2026-03-16T10:15:00Z"),
                Instant.parse("2026-03-16T10:16:00Z")
        );
        DeviceObservation observation = new DeviceObservation(
                "home-001",
                "AA:BB:CC:DD:EE:FF",
                "cam-x2",
                "Axis",
                List.of("_rtsp._tcp.local"),
                List.of("api.vendor.com", "time.vendor.net"),
                List.of(443, 554, 123),
                "ja3-1",
                observedAt
        );
        FingerprintResult fingerprint = new FingerprintResult("IP_CAMERA", "Cam-X2", 91, List.of("ouiVendor"));

        when(s3KeyBuilder.learnedProfileKey("home-001", "AA:BB:CC:DD:EE:FF", observedAt))
                .thenReturn("profiles/learned/home-001/device-AA-BB/profile-2.json");

        service.upsert(Optional.of(existing), observation, fingerprint, "raw-1");

        ArgumentCaptor<DeviceProfileItem> captor = ArgumentCaptor.forClass(DeviceProfileItem.class);
        verify(repository).save(captor.capture());
        DeviceProfileItem saved = captor.getValue();
        assertThat(saved.getAllowedDestinations()).containsExactly("api.vendor.com", "time.vendor.net");
        assertThat(saved.getAllowedPorts()).containsExactly(443, 554, 123);
        assertThat(saved.getAllowedJa3()).containsExactly("ja3-1");
        assertThat(saved.getFirstSeen()).isEqualTo("2026-03-16T10:15:00Z");
    }
}
