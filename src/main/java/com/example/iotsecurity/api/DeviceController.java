package com.example.iotsecurity.api;

import com.example.iotsecurity.common.DeviceIds;
import com.example.iotsecurity.persistence.dynamodb.PolicyDecisionRepository;
import com.example.iotsecurity.policy.PolicyAction;
import com.example.iotsecurity.profile.DeviceProfile;
import com.example.iotsecurity.profile.DeviceProfileService;
import com.example.iotsecurity.reputation.DeviceReputationService;
import com.example.iotsecurity.reputation.ReputationResult;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.server.ResponseStatusException;

import java.time.Instant;
import java.util.List;

@RestController
@RequestMapping("/api/v1/devices")
public class DeviceController {

    private final DeviceProfileService deviceProfileService;
    private final DeviceReputationService deviceReputationService;
    private final PolicyDecisionRepository policyDecisionRepository;

    public DeviceController(
            DeviceProfileService deviceProfileService,
            DeviceReputationService deviceReputationService,
            PolicyDecisionRepository policyDecisionRepository
    ) {
        this.deviceProfileService = deviceProfileService;
        this.deviceReputationService = deviceReputationService;
        this.policyDecisionRepository = policyDecisionRepository;
    }

    @GetMapping("/{siteId}/{mac}")
    public DeviceProfile getProfile(@PathVariable String siteId, @PathVariable String mac) {
        return deviceProfileService.find(siteId, mac)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Device profile not found"));
    }

    @GetMapping("/{siteId}/{mac}/reputation")
    public ReputationResult getReputation(@PathVariable String siteId, @PathVariable String mac) {
        return deviceReputationService.findByDeviceId(DeviceIds.deviceId(siteId, mac))
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Device reputation not found"));
    }

    @GetMapping("/{siteId}/{mac}/decisions")
    public List<DeviceDecisionResponse> getDecisions(
            @PathVariable String siteId,
            @PathVariable String mac,
            @RequestParam(defaultValue = "10") int limit
    ) {
        return policyDecisionRepository.findRecentByDeviceId(DeviceIds.deviceId(siteId, mac), limit).stream()
                .map(item -> new DeviceDecisionResponse(
                        item.getDeviceId(),
                        PolicyAction.valueOf(item.getAction()),
                        item.getScore() == null ? 0 : item.getScore(),
                        item.getReasons(),
                        Instant.parse(item.getDecidedAt())
                ))
                .toList();
    }

    public record DeviceDecisionResponse(
            String deviceId,
            PolicyAction action,
            int score,
            List<String> reasons,
            Instant decidedAt
    ) {
    }
}
