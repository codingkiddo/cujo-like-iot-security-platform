package com.example.iotsecurity.ingestion;

import com.example.iotsecurity.common.DeviceIds;
import com.example.iotsecurity.enforcement.EnforcementService;
import com.example.iotsecurity.fingerprint.DeviceObservation;
import com.example.iotsecurity.fingerprint.FingerprintResult;
import com.example.iotsecurity.fingerprint.FingerprintService;
import com.example.iotsecurity.persistence.dynamodb.PolicyDecisionItem;
import com.example.iotsecurity.persistence.dynamodb.PolicyDecisionRepository;
import com.example.iotsecurity.persistence.s3.ArtifactStore;
import com.example.iotsecurity.persistence.s3.S3KeyBuilder;
import com.example.iotsecurity.policy.PolicyDecision;
import com.example.iotsecurity.policy.PolicyEngine;
import com.example.iotsecurity.profile.DeviceProfile;
import com.example.iotsecurity.profile.DeviceProfileService;
import com.example.iotsecurity.reputation.DeviceReputationService;
import com.example.iotsecurity.reputation.ReputationResult;
import com.example.iotsecurity.urlreputation.UrlReputationResult;
import com.example.iotsecurity.urlreputation.UrlReputationService;
import org.springframework.stereotype.Service;

import java.util.List;
import java.util.Optional;

@Service
public class ObservationIngestionService {

    private final ArtifactStore artifactStore;
    private final S3KeyBuilder s3KeyBuilder;
    private final DeviceProfileService deviceProfileService;
    private final FingerprintService fingerprintService;
    private final UrlReputationService urlReputationService;
    private final DeviceReputationService deviceReputationService;
    private final PolicyEngine policyEngine;
    private final PolicyDecisionRepository policyDecisionRepository;
    private final EnforcementService enforcementService;

    public ObservationIngestionService(
            ArtifactStore artifactStore,
            S3KeyBuilder s3KeyBuilder,
            DeviceProfileService deviceProfileService,
            FingerprintService fingerprintService,
            UrlReputationService urlReputationService,
            DeviceReputationService deviceReputationService,
            PolicyEngine policyEngine,
            PolicyDecisionRepository policyDecisionRepository,
            EnforcementService enforcementService
    ) {
        this.artifactStore = artifactStore;
        this.s3KeyBuilder = s3KeyBuilder;
        this.deviceProfileService = deviceProfileService;
        this.fingerprintService = fingerprintService;
        this.urlReputationService = urlReputationService;
        this.deviceReputationService = deviceReputationService;
        this.policyEngine = policyEngine;
        this.policyDecisionRepository = policyDecisionRepository;
        this.enforcementService = enforcementService;
    }

    public ObservationProcessingResult process(DeviceObservation observation) {
        String rawKey = s3KeyBuilder.rawObservationKey(observation);
        String rawS3Key = artifactStore.putJson(rawKey, observation);

        Optional<DeviceProfile> existingProfile = deviceProfileService.find(observation.siteId(), observation.mac());
        FingerprintResult fingerprintResult = fingerprintService.fingerprint(observation);
        List<UrlReputationResult> urlVerdicts = urlReputationService.checkAll(observation.destinationsOrEmpty());

        String deviceId = DeviceIds.deviceId(observation.siteId(), observation.mac());

        ReputationResult reputationResult = deviceReputationService.evaluateAndSave(
                deviceId,
                existingProfile,
                observation,
                fingerprintResult,
                urlVerdicts
        );

        PolicyDecision decision = policyEngine.evaluate(deviceId, reputationResult, urlVerdicts);
        saveDecision(decision);
        enforcementService.apply(decision);

        DeviceProfile profile = deviceProfileService.upsert(
                existingProfile,
                observation,
                fingerprintResult,
                rawS3Key
        );

        return new ObservationProcessingResult(
                observation.siteId(),
                observation.mac().toUpperCase(),
                profile.deviceType(),
                profile.deviceModel(),
                profile.confidence(),
                reputationResult.score(),
                reputationResult.state(),
                decision.action(),
                profile.rawArtifactS3Key(),
                profile.learnedProfileS3Key(),
                urlVerdicts
        );
    }

    private void saveDecision(PolicyDecision decision) {
        PolicyDecisionItem item = new PolicyDecisionItem();
        item.setDeviceId(decision.deviceId());
        item.setDecidedAt(decision.decidedAt().toString());
        item.setAction(decision.action().name());
        item.setScore(decision.score());
        item.setReasons(decision.reasons());
        policyDecisionRepository.save(item);
    }
}
