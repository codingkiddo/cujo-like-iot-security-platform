package com.example.iotsecurity;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.context.properties.ConfigurationPropertiesScan;

@SpringBootApplication
@ConfigurationPropertiesScan
public class CujoLikeIotSecurityApplication {

    public static void main(String[] args) {
        SpringApplication.run(CujoLikeIotSecurityApplication.class, args);
    }
}
