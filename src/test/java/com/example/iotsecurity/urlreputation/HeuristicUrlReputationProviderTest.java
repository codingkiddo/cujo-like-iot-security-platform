package com.example.iotsecurity.urlreputation;

import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class HeuristicUrlReputationProviderTest {

    private final HeuristicUrlReputationProvider provider = new HeuristicUrlReputationProvider(new UrlNormalizer());

    @Test
    void shouldFlagPhishingLikeUrl() {
        UrlReputationResult result = provider.check("https://verify-account-login-security.example");

        assertThat(result.verdict()).isEqualTo(UrlVerdict.PHISHING);
        assertThat(result.confidence()).isGreaterThanOrEqualTo(90);
    }
}
