package com.example.iotsecurity.api;

import com.example.iotsecurity.fingerprint.DeviceObservation;
import com.example.iotsecurity.fingerprint.FingerprintRuleDescriptor;
import com.example.iotsecurity.fingerprint.FingerprintService;
import com.example.iotsecurity.fingerprint.RuleMatch;
import jakarta.validation.Valid;
import org.springframework.web.bind.annotation.*;

import java.util.List;

@RestController
@RequestMapping("/api/v1/fingerprint-rules")
public class FingerprintRuleController {

    private final FingerprintService fingerprintService;

    public FingerprintRuleController(FingerprintService fingerprintService) {
        this.fingerprintService = fingerprintService;
    }

    @GetMapping
    public List<FingerprintRuleDescriptor> listRules() {
        return fingerprintService.listRules();
    }

    @PostMapping("/test")
    public RuleTestResponse testRules(@Valid @RequestBody DeviceObservation observation) {
        List<RuleMatch> matches = fingerprintService.findAllMatches(observation);
        return new RuleTestResponse(matches);
    }

    public record RuleTestResponse(List<RuleMatch> matches) {
    }
}
