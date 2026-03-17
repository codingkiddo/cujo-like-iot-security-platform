package com.example.iotsecurity.enforcement;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;

@Component
public class DryRunEnforcementAdapter implements EnforcementAdapter {

    private static final Logger log = LoggerFactory.getLogger(DryRunEnforcementAdapter.class);

    @Override
    public void apply(GatewayCommand command) {
        log.info("DRY-RUN enforcement: deviceId={} action={} reasons={}",
                command.deviceId(), command.action(), command.reasons());
    }
}
