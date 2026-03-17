package com.example.iotsecurity.reputation;

import com.example.iotsecurity.fingerprint.DeviceObservation;
import com.example.iotsecurity.fingerprint.FingerprintResult;
import com.example.iotsecurity.persistence.dynamodb.DeviceReputationItem;
import com.example.iotsecurity.persistence.dynamodb.DeviceReputationRepository;
import com.example.iotsecurity.profile.DeviceProfile;
import com.example.iotsecurity.urlreputation.UrlReputationResult;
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
import static org.mockito.Mockito.*;

@ExtendWith(MockitoExtension.class)
class DeviceReputationServiceTest {

    @Mock
    private ReputationCalculator calculator;

    @Mock
    private DeviceReputationRepository repository;

    @InjectMocks
    private DeviceReputationService service;

    @Test
    void shouldPersistCalculatedReputation() {
        DeviceObservation observation = new DeviceObservation(
                "home-001", "AA:BB", "cam", "Axis", List.of(), List.of(), List.of(), null, Instant.now()
        );
        FingerprintResult fingerprint = new FingerprintResult("IP_CAMERA", "Cam", 80, List.of("ouiVendor"));
        ReputationResult calculated = new ReputationResult(
                "home-001#AA:BB", 71, DeviceRiskState.MONITOR, List.of("new_device"), Instant.parse("2026-03-17T08:00:00Z")
        );

        when(calculator.calculate(eq("home-001#AA:BB"), any(), eq(observation), eq(fingerprint), anyList()))
                .thenReturn(calculated);

        ReputationResult result = service.evaluateAndSave(
                "home-001#AA:BB",
                Optional.<DeviceProfile>empty(),
                observation,
                fingerprint,
                List.<UrlReputationResult>of()
        );

        assertThat(result).isEqualTo(calculated);

        ArgumentCaptor<DeviceReputationItem> captor = ArgumentCaptor.forClass(DeviceReputationItem.class);
        verify(repository).save(captor.capture());
        assertThat(captor.getValue().getDeviceId()).isEqualTo("home-001#AA:BB");
        assertThat(captor.getValue().getState()).isEqualTo("MONITOR");
        assertThat(captor.getValue().getScore()).isEqualTo(71);
    }

    @Test
    void shouldMapStoredItemBackToDomain() {
        DeviceReputationItem item = new DeviceReputationItem();
        item.setDeviceId("home-001#AA:BB");
        item.setScore(55);
        item.setState("RESTRICTED");
        item.setReasons(List.of("suspicious_url:bad.example"));
        item.setUpdatedAt("2026-03-17T08:00:00Z");

        when(repository.findByDeviceId("home-001#AA:BB")).thenReturn(Optional.of(item));

        Optional<ReputationResult> result = service.findByDeviceId("home-001#AA:BB");

        assertThat(result).isPresent();
        assertThat(result.get().state()).isEqualTo(DeviceRiskState.RESTRICTED);
        assertThat(result.get().reasons()).containsExactly("suspicious_url:bad.example");
    }
}
