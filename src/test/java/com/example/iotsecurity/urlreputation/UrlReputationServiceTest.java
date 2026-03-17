package com.example.iotsecurity.urlreputation;

import com.example.iotsecurity.persistence.dynamodb.UrlReputationItem;
import com.example.iotsecurity.persistence.dynamodb.UrlReputationRepository;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.*;

@ExtendWith(MockitoExtension.class)
class UrlReputationServiceTest {

    @Mock
    private UrlReputationProvider provider;

    @Mock
    private UrlReputationRepository repository;

    @Mock
    private UrlNormalizer urlNormalizer;

    @InjectMocks
    private UrlReputationService service;

    @Test
    void shouldReturnCachedResultWhenCacheEntryIsFresh() {
        UrlReputationItem item = new UrlReputationItem();
        item.setHostname("bad.example");
        item.setVerdict("PHISHING");
        item.setSource("CACHE");
        item.setConfidence(91);
        item.setCheckedAt(Instant.parse("2026-03-17T08:00:00Z").toString());
        item.setExpiresAt(Instant.now().plus(2, ChronoUnit.HOURS).toString());

        when(urlNormalizer.toHostname("https://bad.example")).thenReturn("bad.example");
        when(repository.findByHostname("bad.example")).thenReturn(Optional.of(item));

        UrlReputationResult result = service.checkAndCache("https://bad.example");

        assertThat(result.hostname()).isEqualTo("bad.example");
        assertThat(result.verdict()).isEqualTo(UrlVerdict.PHISHING);
        verify(provider, never()).check(any());
        verify(repository, never()).save(any());
    }

    @Test
    void shouldCallProviderAndSaveWhenCacheMisses() {
        Instant checkedAt = Instant.parse("2026-03-17T08:00:00Z");
        UrlReputationResult providerResult = new UrlReputationResult(
                "https://unknown.example",
                "unknown.example",
                UrlVerdict.SUSPICIOUS,
                "HEURISTIC",
                70,
                checkedAt
        );

        when(urlNormalizer.toHostname("https://unknown.example")).thenReturn("unknown.example");
        when(repository.findByHostname("unknown.example")).thenReturn(Optional.empty());
        when(provider.check("https://unknown.example")).thenReturn(providerResult);

        UrlReputationResult result = service.checkAndCache("https://unknown.example");

        assertThat(result).isEqualTo(providerResult);

        ArgumentCaptor<UrlReputationItem> captor = ArgumentCaptor.forClass(UrlReputationItem.class);
        verify(repository).save(captor.capture());
        UrlReputationItem saved = captor.getValue();
        assertThat(saved.getHostname()).isEqualTo("unknown.example");
        assertThat(saved.getVerdict()).isEqualTo("SUSPICIOUS");
        assertThat(saved.getExpiresAt()).isEqualTo(checkedAt.plus(6, ChronoUnit.HOURS).toString());
    }

    @Test
    void shouldSkipNullHostnamesInBatchResults() {
        UrlReputationResult invalid = new UrlReputationResult(
                "not a url",
                null,
                UrlVerdict.UNKNOWN,
                "HEURISTIC",
                10,
                Instant.now()
        );
        UrlReputationResult valid = new UrlReputationResult(
                "https://good.example",
                "good.example",
                UrlVerdict.BENIGN,
                "HEURISTIC",
                80,
                Instant.now()
        );

        UrlReputationService spy = spy(service);
        doReturn(invalid).when(spy).checkAndCache("not a url");
        doReturn(valid).when(spy).checkAndCache("https://good.example");

        List<UrlReputationResult> results = spy.checkAll(List.of("not a url", "https://good.example"));

        assertThat(results).containsExactly(valid);
    }
}
