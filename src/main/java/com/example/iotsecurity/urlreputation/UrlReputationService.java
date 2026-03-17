package com.example.iotsecurity.urlreputation;

import com.example.iotsecurity.persistence.dynamodb.UrlReputationItem;
import com.example.iotsecurity.persistence.dynamodb.UrlReputationRepository;
import org.springframework.stereotype.Service;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

@Service
public class UrlReputationService {

    private final UrlReputationProvider provider;
    private final UrlReputationRepository repository;
    private final UrlNormalizer urlNormalizer;

    public UrlReputationService(
            UrlReputationProvider provider,
            UrlReputationRepository repository,
            UrlNormalizer urlNormalizer
    ) {
        this.provider = provider;
        this.repository = repository;
        this.urlNormalizer = urlNormalizer;
    }

    public UrlReputationResult checkAndCache(String input) {
        String hostname = urlNormalizer.toHostname(input);
        if (hostname == null) {
            return provider.check(input);
        }

        Optional<UrlReputationItem> cached = repository.findByHostname(hostname);
        if (cached.isPresent() && !isExpired(cached.get())) {
            return toDomain(cached.get());
        }

        UrlReputationResult result = provider.check(input);
        UrlReputationItem item = new UrlReputationItem();
        item.setHostname(result.hostname());
        item.setVerdict(result.verdict().name());
        item.setSource(result.source());
        item.setConfidence(result.confidence());
        item.setCheckedAt(result.checkedAt().toString());
        item.setExpiresAt(result.checkedAt().plus(6, ChronoUnit.HOURS).toString());
        repository.save(item);
        return result;
    }

    public List<UrlReputationResult> checkAll(List<String> inputs) {
        List<UrlReputationResult> results = new ArrayList<>();
        if (inputs == null) {
            return results;
        }

        for (String input : inputs) {
            UrlReputationResult result = checkAndCache(input);
            if (result.hostname() != null) {
                results.add(result);
            }
        }
        return results;
    }

    public Optional<UrlReputationResult> findByHostname(String hostname) {
        return repository.findByHostname(hostname).map(this::toDomain);
    }

    private boolean isExpired(UrlReputationItem item) {
        if (item.getExpiresAt() == null || item.getExpiresAt().isBlank()) {
            return true;
        }
        return Instant.parse(item.getExpiresAt()).isBefore(Instant.now());
    }

    private UrlReputationResult toDomain(UrlReputationItem item) {
        return new UrlReputationResult(
                item.getHostname(),
                item.getHostname(),
                UrlVerdict.valueOf(item.getVerdict()),
                item.getSource(),
                item.getConfidence() == null ? 0 : item.getConfidence(),
                Instant.parse(item.getCheckedAt())
        );
    }
}
