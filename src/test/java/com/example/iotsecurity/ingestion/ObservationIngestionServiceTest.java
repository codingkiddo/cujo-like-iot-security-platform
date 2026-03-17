package com.example.iotsecurity.ingestion;

import com.example.iotsecurity.enforcement.EnforcementService;
import com.example.iotsecurity.fingerprint.DeviceObservation;
import com.example.iotsecurity.fingerprint.FingerprintResult;
import com.example.iotsecurity.fingerprint.FingerprintService;
import com.example.iotsecurity.persistence.dynamodb.PolicyDecisionItem;
import com.example.iotsecurity.persistence.dynamodb.PolicyDecisionRepository;
import com.example.iotsecurity.persistence.s3.ArtifactStore;
import com.example.iotsecurity.persistence.s3.S3KeyBuilder;
import com.example.iotsecurity.policy.PolicyAction;
import com.example.iotsecurity.policy.PolicyDecision;
import com.example.iotsecurity.policy.PolicyEngine;
import com.example.iotsecurity.profile.BehaviorProfile;
import com.example.iotsecurity.profile.DeviceProfile;
import com.example.iotsecurity.profile.DeviceProfileService;
import com.example.iotsecurity.reputation.DeviceReputationService;
import com.example.iotsecurity.reputation.DeviceRiskState;
import com.example.iotsecurity.reputation.ReputationResult;
import com.example.iotsecurity.urlreputation.UrlReputationResult;
import com.example.iotsecurity.urlreputation.UrlReputationService;
import com.example.iotsecurity.urlreputation.UrlVerdict;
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
import static org.mockito.Mockito.*;

@ExtendWith(MockitoExtension.class)
class ObservationIngestionServiceTest {

    @Mock private ArtifactStore artifactStore;
    @Mock private S3KeyBuilder s3KeyBuilder;
    @Mock private DeviceProfileService deviceProfileService;
    @Mock private FingerprintService fingerprintService;
    @Mock private UrlReputationService urlReputationService;
    @Mock private DeviceReputationService deviceReputationService;
    @Mock private PolicyEngine policyEngine;
    @Mock private PolicyDecisionRepository policyDecisionRepository;
    @Mock private EnforcementService enforcementService;

    @InjectMocks
    private ObservationIngestionService service;

    @Test
    void shouldProcessObservationEndToEnd() {
        DeviceObservation observation = new DeviceObservation(
                "home-001",
                "aa:bb:cc:dd:ee:ff",
                "cam-x2",
                "Axis",
                List.of("_rtsp._tcp.local"),
                List.of("bad.example"),
                List.of(443, 554),
                "ja3-1",
                Instant.parse("2026-03-17T10:15:00Z")
        );
        FingerprintResult fingerprint = new FingerprintResult("IP_CAMERA", "Cam-X2", 91, List.of("ouiVendor"));
        UrlReputationResult urlResult = new UrlReputationResult(
                "https://bad.example",
                "bad.example",
                UrlVerdict.PHISHING,
                "HEURISTIC",
                92,
                Instant.now()
        );
        ReputationResult reputation = new ReputationResult(
                "home-001#AA:BB:CC:DD:EE:FF",
                38,
                DeviceRiskState.QUARANTINED,
                List.of("phishing_url:bad.example"),
                Instant.now()
        );
        PolicyDecision decision = new PolicyDecision(
                "home-001#AA:BB:CC:DD:EE:FF",
                PolicyAction.BLOCK_URL,
                38,
                List.of("phishing_url:bad.example"),
                Instant.now()
        );
        DeviceProfile profile = new DeviceProfile(
                "home-001#AA:BB:CC:DD:EE:FF",
                "home-001",
                "AA:BB:CC:DD:EE:FF",
                "IP_CAMERA",
                "Cam-X2",
                91,
                List.of("ouiVendor"),
                new BehaviorProfile(List.of("bad.example"), List.of(443, 554), List.of("ja3-1")),
                "s3://iot/raw/site=home-001/obs.json",
                "profiles/learned/profile.json",
                Instant.parse("2026-03-17T10:15:00Z"),
                Instant.parse("2026-03-17T10:15:00Z")
        );

        when(s3KeyBuilder.rawObservationKey(observation)).thenReturn("raw/site=home-001/obs.json");
        when(artifactStore.putJson("raw/site=home-001/obs.json", observation)).thenReturn("s3://iot/raw/site=home-001/obs.json");
        when(deviceProfileService.find("home-001", "aa:bb:cc:dd:ee:ff")).thenReturn(Optional.empty());
        when(fingerprintService.fingerprint(observation)).thenReturn(fingerprint);
        when(urlReputationService.checkAll(observation.destinationsOrEmpty())).thenReturn(List.of(urlResult));
        when(deviceReputationService.evaluateAndSave(any(), any(), eq(observation), eq(fingerprint), anyList())).thenReturn(reputation);
        when(policyEngine.evaluate("home-001#AA:BB:CC:DD:EE:FF", reputation, List.of(urlResult))).thenReturn(decision);
        when(deviceProfileService.upsert(Optional.empty(), observation, fingerprint, "s3://iot/raw/site=home-001/obs.json")).thenReturn(profile);

        ObservationProcessingResult result = service.process(observation);

        assertThat(result.siteId()).isEqualTo("home-001");
        assertThat(result.mac()).isEqualTo("AA:BB:CC:DD:EE:FF");
        assertThat(result.policyAction()).isEqualTo(PolicyAction.BLOCK_URL);
        assertThat(result.riskState()).isEqualTo(DeviceRiskState.QUARANTINED);
        assertThat(result.urlReputations()).containsExactly(urlResult);

        ArgumentCaptor<PolicyDecisionItem> decisionCaptor = ArgumentCaptor.forClass(PolicyDecisionItem.class);
        verify(policyDecisionRepository).save(decisionCaptor.capture());
        assertThat(decisionCaptor.getValue().getAction()).isEqualTo("BLOCK_URL");
        verify(enforcementService).apply(decision);
    }
}
