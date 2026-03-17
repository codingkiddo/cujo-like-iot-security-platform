package com.example.iotsecurity.api;

import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/v1/policy")
public class PolicyController {

    @PostMapping("/evaluate")
    public String evaluatePlaceholder() {
        return "Policy evaluation happens through /api/v1/observations in this skeleton.";
    }
}
