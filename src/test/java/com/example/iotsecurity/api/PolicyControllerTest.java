package com.example.iotsecurity.api;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

class PolicyControllerTest {

    private MockMvc mockMvc;

    @BeforeEach
    void setUp() {
        mockMvc = MockMvcBuilders.standaloneSetup(new PolicyController()).build();
    }

    @Test
    void shouldReturnPlaceholderMessage() throws Exception {
        mockMvc.perform(post("/api/v1/policy/evaluate"))
                .andExpect(status().isOk())
                .andExpect(content().string("Policy evaluation happens through /api/v1/observations in this skeleton."));
    }
}
