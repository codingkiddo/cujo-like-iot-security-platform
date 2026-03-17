package com.example.iotsecurity.enforcement;

import com.example.iotsecurity.policy.PolicyDecision;
import org.springframework.stereotype.Service;

@Service
public class EnforcementService {

    private final EnforcementAdapter enforcementAdapter;

    public EnforcementService(EnforcementAdapter enforcementAdapter) {
        this.enforcementAdapter = enforcementAdapter;
    }

    public void apply(PolicyDecision decision) {
        enforcementAdapter.apply(new GatewayCommand(
                decision.deviceId(),
                decision.action(),
                decision.reasons()
        ));
    }
}
