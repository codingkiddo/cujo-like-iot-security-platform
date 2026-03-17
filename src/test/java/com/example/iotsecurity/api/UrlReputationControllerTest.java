package com.example.iotsecurity.api;

import com.example.iotsecurity.urlreputation.UrlReputationResult;
import com.example.iotsecurity.urlreputation.UrlReputationService;
import com.example.iotsecurity.urlreputation.UrlVerdict;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

import java.time.Instant;
import java.util.Optional;

import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@ExtendWith(MockitoExtension.class)
class UrlReputationControllerTest {

    @Mock
    private UrlReputationService urlReputationService;

    private MockMvc mockMvc;

    @BeforeEach
    void setUp() {
        mockMvc = MockMvcBuilders.standaloneSetup(new UrlReputationController(urlReputationService)).build();
    }

    @Test
    void shouldCheckUrl() throws Exception {
        UrlReputationResult result = new UrlReputationResult(
                "https://bad.example",
                "bad.example",
                UrlVerdict.PHISHING,
                "HEURISTIC",
                92,
                Instant.parse("2026-03-17T10:16:00Z")
        );
        when(urlReputationService.checkAndCache("https://bad.example")).thenReturn(result);

        mockMvc.perform(post("/api/v1/url-reputation/check")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                { "url": "https://bad.example" }
                                """))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.verdict").value("PHISHING"));
    }

    @Test
    void shouldGetCachedHostnameVerdict() throws Exception {
        UrlReputationResult result = new UrlReputationResult(
                "https://good.example",
                "good.example",
                UrlVerdict.BENIGN,
                "CACHE",
                80,
                Instant.parse("2026-03-17T10:16:00Z")
        );
        when(urlReputationService.findByHostname("good.example")).thenReturn(Optional.of(result));

        mockMvc.perform(get("/api/v1/url-reputation/good.example"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.hostname").value("good.example"))
                .andExpect(jsonPath("$.verdict").value("BENIGN"));
    }
}
