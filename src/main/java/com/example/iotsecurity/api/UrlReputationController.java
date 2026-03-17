package com.example.iotsecurity.api;

import com.example.iotsecurity.urlreputation.UrlReputationResult;
import com.example.iotsecurity.urlreputation.UrlReputationService;
import jakarta.validation.constraints.NotBlank;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.server.ResponseStatusException;

@RestController
@RequestMapping("/api/v1/url-reputation")
public class UrlReputationController {

    private final UrlReputationService urlReputationService;

    public UrlReputationController(UrlReputationService urlReputationService) {
        this.urlReputationService = urlReputationService;
    }

    @PostMapping("/check")
    public UrlReputationResult check(@RequestBody CheckUrlRequest request) {
        return urlReputationService.checkAndCache(request.url());
    }

    @GetMapping("/{hostname}")
    public UrlReputationResult get(@PathVariable String hostname) {
        return urlReputationService.findByHostname(hostname)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "URL reputation not found"));
    }

    public record CheckUrlRequest(@NotBlank String url) {
    }
}
