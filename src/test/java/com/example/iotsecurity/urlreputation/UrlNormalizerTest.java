package com.example.iotsecurity.urlreputation;

import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class UrlNormalizerTest {

    private final UrlNormalizer urlNormalizer = new UrlNormalizer();

    @Test
    void shouldExtractHostnameFromFullUrl() {
        assertThat(urlNormalizer.toHostname("https://sub.example.com/path?q=1"))
                .isEqualTo("sub.example.com");
    }

    @Test
    void shouldAssumeHttpsWhenSchemeMissing() {
        assertThat(urlNormalizer.toHostname("device.vendor.net"))
                .isEqualTo("device.vendor.net");
    }

    @Test
    void shouldReturnNullForBlankOrInvalidInput() {
        assertThat(urlNormalizer.toHostname(" ")).isNull();
        assertThat(urlNormalizer.toHostname("http://[invalid")).isNull();
    }
}
