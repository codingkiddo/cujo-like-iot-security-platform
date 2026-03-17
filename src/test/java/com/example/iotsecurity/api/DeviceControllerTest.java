package com.example.iotsecurity.api;

import com.example.iotsecurity.persistence.dynamodb.PolicyDecisionItem;
import com.example.iotsecurity.persistence.dynamodb.PolicyDecisionRepository;
import com.example.iotsecurity.profile.BehaviorProfile;
import com.example.iotsecurity.profile.DeviceProfile;
import com.example.iotsecurity.profile.DeviceProfileService;
import com.example.iotsecurity.reputation.DeviceReputationService;
import com.example.iotsecurity.reputation.DeviceRiskState;
import com.example.iotsecurity.reputation.ReputationResult;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

import java.time.Instant;
import java.util.List;
import java.util.Optional;

import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

@ExtendWith(MockitoExtension.class)
class DeviceControllerTest {

    @Mock private DeviceProfileService deviceProfileService;
    @Mock private DeviceReputationService deviceReputationService;
    @Mock private PolicyDecisionRepository policyDecisionRepository;

    private MockMvc mockMvc;

    @BeforeEach
    void setUp() {
        mockMvc = MockMvcBuilders.standaloneSetup(new DeviceController(
                deviceProfileService,
                deviceReputationService,
                policyDecisionRepository
        )).build();
    }

    @Test
    void shouldReturnDeviceProfile() throws Exception {
        DeviceProfile profile = new DeviceProfile(
                "home-001#AA:BB:CC:DD:EE:FF",
                "home-001",
                "AA:BB:CC:DD:EE:FF",
                "IP_CAMERA",
                "Cam-X2",
                91,
                List.of("ouiVendor"),
                new BehaviorProfile(List.of("api.vendor.com"), List.of(443, 554), List.of("ja3-1")),
                "raw-key",
                "learned-key",
                Instant.parse("2026-03-16T10:15:00Z"),
                Instant.parse("2026-03-17T10:15:00Z")
        );
        when(deviceProfileService.find("home-001", "AA:BB:CC:DD:EE:FF")).thenReturn(Optional.of(profile));

        mockMvc.perform(get("/api/v1/devices/home-001/AA:BB:CC:DD:EE:FF"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.deviceType").value("IP_CAMERA"))
                .andExpect(jsonPath("$.confidence").value(91));
    }

    @Test
    void shouldReturnReputation() throws Exception {
        ReputationResult result = new ReputationResult(
                "home-001#AA:BB:CC:DD:EE:FF",
                74,
                DeviceRiskState.MONITOR,
                List.of("new_device"),
                Instant.parse("2026-03-17T10:16:00Z")
        );
        when(deviceReputationService.findByDeviceId("home-001#AA:BB:CC:DD:EE:FF")).thenReturn(Optional.of(result));

        mockMvc.perform(get("/api/v1/devices/home-001/AA:BB:CC:DD:EE:FF/reputation"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.state").value("MONITOR"))
                .andExpect(jsonPath("$.score").value(74));
    }

    @Test
    void shouldReturnRecentDecisions() throws Exception {
        PolicyDecisionItem item = new PolicyDecisionItem();
        item.setDeviceId("home-001#AA:BB:CC:DD:EE:FF");
        item.setAction("RESTRICT");
        item.setScore(52);
        item.setReasons(List.of("suspicious_url:bad.example"));
        item.setDecidedAt("2026-03-17T10:17:00Z");

        when(policyDecisionRepository.findRecentByDeviceId("home-001#AA:BB:CC:DD:EE:FF", 5)).thenReturn(List.of(item));

        mockMvc.perform(get("/api/v1/devices/home-001/AA:BB:CC:DD:EE:FF/decisions?limit=5"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$[0].action").value("RESTRICT"))
                .andExpect(jsonPath("$[0].score").value(52));
    }
}
