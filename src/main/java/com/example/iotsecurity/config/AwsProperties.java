package com.example.iotsecurity.config;

import org.springframework.boot.context.properties.ConfigurationProperties;

@ConfigurationProperties(prefix = "app.aws")
public class AwsProperties {

    private String region = "us-east-1";
    private String endpoint = "http://localhost:4566";
    private String accessKey = "test";
    private String secretKey = "test";
    private final S3 s3 = new S3();
    private final Dynamo dynamo = new Dynamo();

    public String getRegion() {
        return region;
    }

    public void setRegion(String region) {
        this.region = region;
    }

    public String getEndpoint() {
        return endpoint;
    }

    public void setEndpoint(String endpoint) {
        this.endpoint = endpoint;
    }

    public String getAccessKey() {
        return accessKey;
    }

    public void setAccessKey(String accessKey) {
        this.accessKey = accessKey;
    }

    public String getSecretKey() {
        return secretKey;
    }

    public void setSecretKey(String secretKey) {
        this.secretKey = secretKey;
    }

    public S3 getS3() {
        return s3;
    }

    public Dynamo getDynamo() {
        return dynamo;
    }

    public static class S3 {
        private String bucketName = "iot-security-artifacts";

        public String getBucketName() {
            return bucketName;
        }

        public void setBucketName(String bucketName) {
            this.bucketName = bucketName;
        }
    }

    public static class Dynamo {
        private String deviceProfilesTable = "iot-device-profiles";
        private String deviceReputationsTable = "iot-device-reputations";
        private String policyDecisionsTable = "iot-policy-decisions";
        private String urlReputationsTable = "iot-url-reputations";

        public String getDeviceProfilesTable() {
            return deviceProfilesTable;
        }

        public void setDeviceProfilesTable(String deviceProfilesTable) {
            this.deviceProfilesTable = deviceProfilesTable;
        }

        public String getDeviceReputationsTable() {
            return deviceReputationsTable;
        }

        public void setDeviceReputationsTable(String deviceReputationsTable) {
            this.deviceReputationsTable = deviceReputationsTable;
        }

        public String getPolicyDecisionsTable() {
            return policyDecisionsTable;
        }

        public void setPolicyDecisionsTable(String policyDecisionsTable) {
            this.policyDecisionsTable = policyDecisionsTable;
        }

        public String getUrlReputationsTable() {
            return urlReputationsTable;
        }

        public void setUrlReputationsTable(String urlReputationsTable) {
            this.urlReputationsTable = urlReputationsTable;
        }
    }
}
