package com.example.iotsecurity.enforcement;

public interface EnforcementAdapter {
    void apply(GatewayCommand command);
}
