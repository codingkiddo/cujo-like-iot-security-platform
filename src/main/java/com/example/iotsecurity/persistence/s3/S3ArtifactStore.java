package com.example.iotsecurity.persistence.s3;

import com.example.iotsecurity.config.AwsProperties;
import org.springframework.stereotype.Component;
import tools.jackson.databind.ObjectMapper;
import software.amazon.awssdk.core.sync.RequestBody;
import software.amazon.awssdk.services.s3.S3Client;
import software.amazon.awssdk.services.s3.model.PutObjectRequest;

@Component
public class S3ArtifactStore implements ArtifactStore {

    private final S3Client s3Client;
    private final AwsProperties properties;
    private final ObjectMapper objectMapper;

    public S3ArtifactStore(S3Client s3Client, AwsProperties properties, ObjectMapper objectMapper) {
        this.s3Client = s3Client;
        this.properties = properties;
        this.objectMapper = objectMapper;
    }

    @Override
    public String putJson(String key, Object payload) {
        try {
            byte[] bytes = objectMapper.writerWithDefaultPrettyPrinter().writeValueAsBytes(payload);

            PutObjectRequest request = PutObjectRequest.builder()
                    .bucket(properties.getS3().getBucketName())
                    .key(key)
                    .contentType("application/json")
                    .build();

            s3Client.putObject(request, RequestBody.fromBytes(bytes));
            return "s3://" + properties.getS3().getBucketName() + "/" + key;
        } catch (Exception ex) {
            throw new IllegalStateException("Failed to store JSON artifact in S3 for key: " + key, ex);
        }
    }
}
