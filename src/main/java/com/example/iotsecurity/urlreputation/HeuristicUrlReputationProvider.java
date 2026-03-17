package com.example.iotsecurity.urlreputation;

import org.springframework.context.annotation.Primary;
import org.springframework.stereotype.Component;

import java.time.Instant;

@Component
@Primary
public class HeuristicUrlReputationProvider implements UrlReputationProvider {

    private final UrlNormalizer urlNormalizer;

    public HeuristicUrlReputationProvider(UrlNormalizer urlNormalizer) {
        this.urlNormalizer = urlNormalizer;
    }

    @Override
    public UrlReputationResult check(String input) {
        String hostname = urlNormalizer.toHostname(input);
        if (hostname == null) {
            return new UrlReputationResult(input, null, UrlVerdict.UNKNOWN, "HEURISTIC", 10, Instant.now());
        }

        String value = hostname.toLowerCase();

        if (value.contains("phish") || value.contains("verify-account")
                || value.contains("login-security") || value.contains("password-reset")) {
            return new UrlReputationResult(input, hostname, UrlVerdict.PHISHING, "HEURISTIC", 92, Instant.now());
        }

        if (value.contains("malware") || value.contains("botnet") || value.contains("exploit") || value.contains("evil")) {
            return new UrlReputationResult(input, hostname, UrlVerdict.MALWARE, "HEURISTIC", 95, Instant.now());
        }

        if (value.contains("freegift") || value.contains("cheap") || value.contains("unknown") || value.endsWith(".zip")) {
            return new UrlReputationResult(input, hostname, UrlVerdict.SUSPICIOUS, "HEURISTIC", 70, Instant.now());
        }

        if (value.contains("google") || value.contains("netflix") || value.contains("samsung")
                || value.contains("vendor") || value.contains("time.")) {
            return new UrlReputationResult(input, hostname, UrlVerdict.BENIGN, "HEURISTIC", 80, Instant.now());
        }

        return new UrlReputationResult(input, hostname, UrlVerdict.UNKNOWN, "HEURISTIC", 35, Instant.now());
    }
}
