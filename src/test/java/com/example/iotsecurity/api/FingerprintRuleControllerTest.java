package com.example.iotsecurity.api;

import com.example.iotsecurity.fingerprint.*;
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
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@ExtendWith(MockitoExtension.class)
class FingerprintRuleControllerTest {

    @Mock
    private FingerprintService fingerprintService;

    private MockMvc mockMvc;

    @BeforeEach
    void setUp() {
        mockMvc = MockMvcBuilders.standaloneSetup(new FingerprintRuleController(fingerprintService)).build();
    }

    @Test
    void shouldListRules() throws Exception {
        when(fingerprintService.listRules()).thenReturn(List.of(
                new FingerprintRuleDescriptor("camera-axis-rtsp", "Axis camera via OUI + RTSP", "IP_CAMERA", 75)
        ));

        mockMvc.perform(get("/api/v1/fingerprint-rules"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$[0].ruleId").value("camera-axis-rtsp"))
                .andExpect(jsonPath("$[0].deviceType").value("IP_CAMERA"));
    }

    @Test
    void shouldReturnRuleMatchesForObservation() throws Exception {
    	when(fingerprintService.findAllMatches(any())).thenReturn(List.of(
    	        new RuleMatch(
    	                "camera-axis-rtsp",
    	                "IpCameraFingerprintRule",
    	                "IP_CAMERA",
    	                "Generic Camera",
    	                85,
    	                List.of("ouiVendor", "ports:554")
    	        )
    	));

        mockMvc.perform(post("/api/v1/fingerprint-rules/test")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {
                                  "siteId": "home-001",
                                  "mac": "AA:BB:CC:DD:EE:FF",
                                  "hostname": "cam-x2",
                                  "observedAt": "2026-03-17T10:15:00Z"
                                }
                                """))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.matches[0].deviceType").value("IP_CAMERA"))
                .andExpect(jsonPath("$.matches[0].score").value(85));
    }
}
