package com.example.iotsecurity.urlreputation;

import org.springframework.stereotype.Component;

import java.net.URI;

@Component
public class UrlNormalizer {

    public String toHostname(String input) {
        if (input == null || input.isBlank()) {
            return null;
        }

        String candidate = input.trim();

        try {
            if (!candidate.contains("://")) {
                candidate = "https://" + candidate;
            }
            URI uri = URI.create(candidate);
            return uri.getHost();
        } catch (IllegalArgumentException ex) {
            return null;
        }
    }
}
