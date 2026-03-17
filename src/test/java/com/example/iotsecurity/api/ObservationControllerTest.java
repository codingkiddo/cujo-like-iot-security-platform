package com.example.iotsecurity.api;

import com.example.iotsecurity.ingestion.ObservationIngestionService;
import com.example.iotsecurity.ingestion.ObservationProcessingResult;
import com.example.iotsecurity.policy.PolicyAction;
import com.example.iotsecurity.reputation.DeviceRiskState;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

import java.util.List;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

@ExtendWith(MockitoExtension.class)
class ObservationControllerTest {

    @Mock
    private ObservationIngestionService observationIngestionService;

    private MockMvc mockMvc;

    @BeforeEach
    void setUp() {
        mockMvc = MockMvcBuilders.standaloneSetup(new ObservationController(observationIngestionService)).build();
    }

    @Test
    void shouldAcceptObservation() throws Exception {
        ObservationProcessingResult result = new ObservationProcessingResult(
                "home-001",
                "AA:BB:CC:DD:EE:FF",
                "IP_CAMERA",
                "Cam-X2",
                91,
                74,
                DeviceRiskState.MONITOR,
                PolicyAction.ALLOW_WITH_LOGGING,
                "raw-key",
                "learned-key",
                List.of()
        );
        when(observationIngestionService.process(any())).thenReturn(result);

        mockMvc.perform(post("/api/v1/observations")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {
                                  "siteId": "home-001",
                                  "mac": "AA:BB:CC:DD:EE:FF",
                                  "hostname": "cam-x2",
                                  "ouiVendor": "Axis",
                                  "mdnsServices": ["_rtsp._tcp.local"],
                                  "destinations": ["api.vendor.com"],
                                  "ports": [443, 554],
                                  "ja3": "ja3-1",
                                  "observedAt": "2026-03-17T10:15:00Z"
                                }
                                """))
                .andExpect(status().isAccepted())
                .andExpect(jsonPath("$.deviceType").value("IP_CAMERA"))
                .andExpect(jsonPath("$.policyAction").value("ALLOW_WITH_LOGGING"));
    }

    @Test
    void shouldReturnPlaceholderForS3Event() throws Exception {
        mockMvc.perform(post("/api/v1/observations/s3-event")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{" + "\"Records\":[]}"))
                .andExpect(status().isAccepted())
                .andExpect(content().string(org.hamcrest.Matchers.containsString("Received S3 event payload")));
    }
}
