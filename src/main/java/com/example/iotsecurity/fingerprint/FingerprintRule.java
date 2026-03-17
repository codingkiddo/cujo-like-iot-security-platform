package com.example.iotsecurity.fingerprint;

import java.util.Optional;

public interface FingerprintRule {

    Optional<RuleMatch> match(DeviceObservation observation);

    FingerprintRuleDescriptor descriptor();
}
