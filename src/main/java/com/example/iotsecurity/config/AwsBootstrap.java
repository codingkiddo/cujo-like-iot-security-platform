package com.example.iotsecurity.config;

import com.example.iotsecurity.persistence.dynamodb.DeviceProfileItem;
import com.example.iotsecurity.persistence.dynamodb.DeviceReputationItem;
import com.example.iotsecurity.persistence.dynamodb.PolicyDecisionItem;
import com.example.iotsecurity.persistence.dynamodb.UrlReputationItem;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.ApplicationRunner;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import software.amazon.awssdk.enhanced.dynamodb.DynamoDbEnhancedClient;
import software.amazon.awssdk.enhanced.dynamodb.TableSchema;
import software.amazon.awssdk.services.dynamodb.model.ResourceNotFoundException;
import software.amazon.awssdk.services.s3.S3Client;
import software.amazon.awssdk.services.s3.model.CreateBucketRequest;
import software.amazon.awssdk.services.s3.model.HeadBucketRequest;
import software.amazon.awssdk.services.s3.model.S3Exception;

@Configuration
public class AwsBootstrap {

    private static final Logger log = LoggerFactory.getLogger(AwsBootstrap.class);

    @Bean
    ApplicationRunner bootstrapAwsResources(
            S3Client s3Client,
            DynamoDbEnhancedClient enhancedClient,
            AwsProperties properties
    ) {
        return args -> {
            createBucketIfMissing(s3Client, properties.getS3().getBucketName());

            createTableIfMissing(
                    enhancedClient,
                    properties.getDynamo().getDeviceProfilesTable(),
                    TableSchema.fromBean(DeviceProfileItem.class)
            );
            createTableIfMissing(
                    enhancedClient,
                    properties.getDynamo().getDeviceReputationsTable(),
                    TableSchema.fromBean(DeviceReputationItem.class)
            );
            createTableIfMissing(
                    enhancedClient,
                    properties.getDynamo().getPolicyDecisionsTable(),
                    TableSchema.fromBean(PolicyDecisionItem.class)
            );
            createTableIfMissing(
                    enhancedClient,
                    properties.getDynamo().getUrlReputationsTable(),
                    TableSchema.fromBean(UrlReputationItem.class)
            );
        };
    }

    private void createBucketIfMissing(S3Client s3Client, String bucketName) {
        try {
            s3Client.headBucket(HeadBucketRequest.builder().bucket(bucketName).build());
            log.info("S3 bucket already exists: {}", bucketName);
        } catch (S3Exception ex) {
            if (ex.statusCode() == 404 || ex.awsErrorDetails() == null) {
                s3Client.createBucket(CreateBucketRequest.builder().bucket(bucketName).build());
                log.info("Created S3 bucket: {}", bucketName);
            } else {
                throw ex;
            }
        }
    }

    private <T> void createTableIfMissing(
            DynamoDbEnhancedClient enhancedClient,
            String tableName,
            TableSchema<T> tableSchema
    ) {
        var table = enhancedClient.table(tableName, tableSchema);
        try {
            table.describeTable();
            log.info("DynamoDB table already exists: {}", tableName);
        } catch (ResourceNotFoundException ex) {
            table.createTable();
            log.info("Created DynamoDB table: {}", tableName);
        }
    }
}