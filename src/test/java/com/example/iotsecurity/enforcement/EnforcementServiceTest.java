package com.example.iotsecurity.enforcement;

import com.example.iotsecurity.policy.PolicyAction;
import com.example.iotsecurity.policy.PolicyDecision;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.time.Instant;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.verify;

@ExtendWith(MockitoExtension.class)
class EnforcementServiceTest {

    @Mock
    private EnforcementAdapter enforcementAdapter;

    @InjectMocks
    private EnforcementService service;

    @Test
    void shouldTranslatePolicyDecisionToGatewayCommand() {
        PolicyDecision decision = new PolicyDecision(
                "home-001#AA:BB",
                PolicyAction.RESTRICT,
                52,
                List.of("suspicious_url:bad.example"),
                Instant.parse("2026-03-17T08:00:00Z")
        );

        service.apply(decision);

        ArgumentCaptor<GatewayCommand> captor = ArgumentCaptor.forClass(GatewayCommand.class);
        verify(enforcementAdapter).apply(captor.capture());
        GatewayCommand command = captor.getValue();
        assertThat(command.deviceId()).isEqualTo("home-001#AA:BB");
        assertThat(command.action()).isEqualTo(PolicyAction.RESTRICT);
        assertThat(command.reasons()).containsExactly("suspicious_url:bad.example");
    }
}
