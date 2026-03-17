package com.example.iotsecurity.persistence.dynamodb;

import software.amazon.awssdk.enhanced.dynamodb.mapper.annotations.DynamoDbBean;
import software.amazon.awssdk.enhanced.dynamodb.mapper.annotations.DynamoDbPartitionKey;

import java.util.List;

@DynamoDbBean
public class DeviceProfileItem {

    private String deviceId;
    private String siteId;
    private String mac;
    private String deviceType;
    private String deviceModel;
    private Integer confidence;
    private List<String> matchedBy;
    private List<String> allowedDestinations;
    private List<Integer> allowedPorts;
    private List<String> allowedJa3;
    private String rawArtifactS3Key;
    private String learnedProfileS3Key;
    private String firstSeen;
    private String lastSeen;

    @DynamoDbPartitionKey
    public String getDeviceId() {
        return deviceId;
    }

    public void setDeviceId(String deviceId) {
        this.deviceId = deviceId;
    }

    public String getSiteId() {
        return siteId;
    }

    public void setSiteId(String siteId) {
        this.siteId = siteId;
    }

    public String getMac() {
        return mac;
    }

    public void setMac(String mac) {
        this.mac = mac;
    }

    public String getDeviceType() {
        return deviceType;
    }

    public void setDeviceType(String deviceType) {
        this.deviceType = deviceType;
    }

    public String getDeviceModel() {
        return deviceModel;
    }

    public void setDeviceModel(String deviceModel) {
        this.deviceModel = deviceModel;
    }

    public Integer getConfidence() {
        return confidence;
    }

    public void setConfidence(Integer confidence) {
        this.confidence = confidence;
    }

    public List<String> getMatchedBy() {
        return matchedBy;
    }

    public void setMatchedBy(List<String> matchedBy) {
        this.matchedBy = matchedBy;
    }

    public List<String> getAllowedDestinations() {
        return allowedDestinations;
    }

    public void setAllowedDestinations(List<String> allowedDestinations) {
        this.allowedDestinations = allowedDestinations;
    }

    public List<Integer> getAllowedPorts() {
        return allowedPorts;
    }

    public void setAllowedPorts(List<Integer> allowedPorts) {
        this.allowedPorts = allowedPorts;
    }

    public List<String> getAllowedJa3() {
        return allowedJa3;
    }

    public void setAllowedJa3(List<String> allowedJa3) {
        this.allowedJa3 = allowedJa3;
    }

    public String getRawArtifactS3Key() {
        return rawArtifactS3Key;
    }

    public void setRawArtifactS3Key(String rawArtifactS3Key) {
        this.rawArtifactS3Key = rawArtifactS3Key;
    }

    public String getLearnedProfileS3Key() {
        return learnedProfileS3Key;
    }

    public void setLearnedProfileS3Key(String learnedProfileS3Key) {
        this.learnedProfileS3Key = learnedProfileS3Key;
    }

    public String getFirstSeen() {
        return firstSeen;
    }

    public void setFirstSeen(String firstSeen) {
        this.firstSeen = firstSeen;
    }

    public String getLastSeen() {
        return lastSeen;
    }

    public void setLastSeen(String lastSeen) {
        this.lastSeen = lastSeen;
    }
}
