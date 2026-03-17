package com.example.iotsecurity.persistence.dynamodb;

import com.example.iotsecurity.config.AwsProperties;
import org.springframework.stereotype.Repository;
import software.amazon.awssdk.enhanced.dynamodb.DynamoDbEnhancedClient;
import software.amazon.awssdk.enhanced.dynamodb.DynamoDbTable;
import software.amazon.awssdk.enhanced.dynamodb.Key;
import software.amazon.awssdk.enhanced.dynamodb.TableSchema;

import java.util.Optional;

@Repository
public class UrlReputationRepository {

    private final DynamoDbTable<UrlReputationItem> table;

    public UrlReputationRepository(DynamoDbEnhancedClient enhancedClient, AwsProperties properties) {
        this.table = enhancedClient.table(
                properties.getDynamo().getUrlReputationsTable(),
                TableSchema.fromBean(UrlReputationItem.class)
        );
    }

    public void save(UrlReputationItem item) {
        table.putItem(item);
    }

    public Optional<UrlReputationItem> findByHostname(String hostname) {
        return Optional.ofNullable(table.getItem(Key.builder().partitionValue(hostname).build()));
    }
}
