package com.example.iotsecurity.reputation;

import com.example.iotsecurity.fingerprint.DeviceObservation;
import com.example.iotsecurity.fingerprint.FingerprintResult;
import com.example.iotsecurity.persistence.dynamodb.DeviceReputationItem;
import com.example.iotsecurity.persistence.dynamodb.DeviceReputationRepository;
import com.example.iotsecurity.profile.DeviceProfile;
import com.example.iotsecurity.urlreputation.UrlReputationResult;
import org.springframework.stereotype.Service;

import java.util.List;
import java.util.Optional;

@Service
public class DeviceReputationService {

    private final ReputationCalculator calculator;
    private final DeviceReputationRepository repository;

    public DeviceReputationService(ReputationCalculator calculator, DeviceReputationRepository repository) {
        this.calculator = calculator;
        this.repository = repository;
    }

    public ReputationResult evaluateAndSave(
            String deviceId,
            Optional<DeviceProfile> existingProfile,
            DeviceObservation observation,
            FingerprintResult fingerprintResult,
            List<UrlReputationResult> urlVerdicts
    ) {
        ReputationResult result = calculator.calculate(
                deviceId,
                existingProfile,
                observation,
                fingerprintResult,
                urlVerdicts
        );

        DeviceReputationItem item = new DeviceReputationItem();
        item.setDeviceId(result.deviceId());
        item.setScore(result.score());
        item.setState(result.state().name());
        item.setReasons(result.reasons());
        item.setUpdatedAt(result.updatedAt().toString());
        repository.save(item);

        return result;
    }

    public Optional<ReputationResult> findByDeviceId(String deviceId) {
        return repository.findByDeviceId(deviceId)
                .map(item -> new ReputationResult(
                        item.getDeviceId(),
                        item.getScore() == null ? 0 : item.getScore(),
                        DeviceRiskState.valueOf(item.getState()),
                        item.getReasons(),
                        java.time.Instant.parse(item.getUpdatedAt())
                ));
    }
}
