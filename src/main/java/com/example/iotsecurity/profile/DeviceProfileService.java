package com.example.iotsecurity.profile;

import com.example.iotsecurity.common.DeviceIds;
import com.example.iotsecurity.fingerprint.DeviceObservation;
import com.example.iotsecurity.fingerprint.FingerprintResult;
import com.example.iotsecurity.persistence.dynamodb.DeviceProfileItem;
import com.example.iotsecurity.persistence.dynamodb.DeviceProfileRepository;
import com.example.iotsecurity.persistence.s3.ArtifactStore;
import com.example.iotsecurity.persistence.s3.S3KeyBuilder;
import org.springframework.stereotype.Service;

import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Optional;

@Service
public class DeviceProfileService {

    private final DeviceProfileRepository repository;
    private final ArtifactStore artifactStore;
    private final S3KeyBuilder s3KeyBuilder;

    public DeviceProfileService(
            DeviceProfileRepository repository,
            ArtifactStore artifactStore,
            S3KeyBuilder s3KeyBuilder
    ) {
        this.repository = repository;
        this.artifactStore = artifactStore;
        this.s3KeyBuilder = s3KeyBuilder;
    }

    public Optional<DeviceProfile> find(String siteId, String mac) {
        return repository.findByDeviceId(DeviceIds.deviceId(siteId, mac))
                .map(this::toDomain);
    }

    public DeviceProfile upsert(
            Optional<DeviceProfile> existingProfile,
            DeviceObservation observation,
            FingerprintResult fingerprintResult,
            String rawArtifactS3Key
    ) {
        String deviceId = DeviceIds.deviceId(observation.siteId(), observation.mac());

        BehaviorProfile mergedBehaviorProfile = mergeBehaviorProfile(existingProfile.orElse(null), observation);

        String learnedProfileKey = s3KeyBuilder.learnedProfileKey(observation.siteId(), observation.mac(), observation.observedAt());
        artifactStore.putJson(learnedProfileKey, mergedBehaviorProfile);

        Instant firstSeen = existingProfile.map(DeviceProfile::firstSeen).orElse(observation.observedAt());

        DeviceProfileItem item = new DeviceProfileItem();
        item.setDeviceId(deviceId);
        item.setSiteId(observation.siteId());
        item.setMac(observation.mac().toUpperCase());
        item.setDeviceType(fingerprintResult.deviceType());
        item.setDeviceModel(fingerprintResult.deviceModel());
        item.setConfidence(fingerprintResult.confidence());
        item.setMatchedBy(safeList(fingerprintResult.matchedBy()));
        item.setAllowedDestinations(safeList(mergedBehaviorProfile.allowedDestinations()));
        item.setAllowedPorts(safePorts(mergedBehaviorProfile.allowedPorts()));
        item.setAllowedJa3(safeList(mergedBehaviorProfile.allowedJa3()));
        item.setRawArtifactS3Key(rawArtifactS3Key);
        item.setLearnedProfileS3Key(learnedProfileKey);
        item.setFirstSeen(firstSeen.toString());
        item.setLastSeen(observation.observedAt().toString());

        repository.save(item);
        return toDomain(item);
    }

    private BehaviorProfile mergeBehaviorProfile(DeviceProfile existingProfile, DeviceObservation observation) {
        LinkedHashSet<String> destinations = new LinkedHashSet<>();
        LinkedHashSet<Integer> ports = new LinkedHashSet<>();
        LinkedHashSet<String> ja3s = new LinkedHashSet<>();

        if (existingProfile != null && existingProfile.behaviorProfile() != null) {
            destinations.addAll(safeList(existingProfile.behaviorProfile().allowedDestinations()));
            ports.addAll(safePorts(existingProfile.behaviorProfile().allowedPorts()));
            ja3s.addAll(safeList(existingProfile.behaviorProfile().allowedJa3()));
        }

        destinations.addAll(safeList(observation.destinationsOrEmpty()));
        ports.addAll(safePorts(observation.portsOrEmpty()));

        if (observation.ja3() != null && !observation.ja3().isBlank()) {
            ja3s.add(observation.ja3());
        }

        return new BehaviorProfile(
                new ArrayList<>(destinations),
                new ArrayList<>(ports),
                new ArrayList<>(ja3s)
        );
    }

    private List<String> safeList(List<String> values) {
        return values == null ? List.of() : values;
    }

    private List<Integer> safePorts(List<Integer> ports) {
        return ports == null ? List.of() : ports;
    }

    private DeviceProfile toDomain(DeviceProfileItem item) {
        BehaviorProfile profile = new BehaviorProfile(
                safeList(item.getAllowedDestinations()),
                safePorts(item.getAllowedPorts()),
                safeList(item.getAllowedJa3())
        );

        return new DeviceProfile(
                item.getDeviceId(),
                item.getSiteId(),
                item.getMac(),
                item.getDeviceType(),
                item.getDeviceModel(),
                item.getConfidence() == null ? 0 : item.getConfidence(),
                safeList(item.getMatchedBy()),
                profile,
                item.getRawArtifactS3Key(),
                item.getLearnedProfileS3Key(),
                Instant.parse(item.getFirstSeen()),
                Instant.parse(item.getLastSeen())
        );
    }
}
