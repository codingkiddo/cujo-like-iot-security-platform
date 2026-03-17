package com.example.iotsecurity.persistence.dynamodb;

import com.example.iotsecurity.config.AwsProperties;
import org.springframework.stereotype.Repository;
import software.amazon.awssdk.enhanced.dynamodb.DynamoDbEnhancedClient;
import software.amazon.awssdk.enhanced.dynamodb.DynamoDbTable;
import software.amazon.awssdk.enhanced.dynamodb.Key;
import software.amazon.awssdk.enhanced.dynamodb.TableSchema;

import java.util.Optional;

@Repository
public class DeviceReputationRepository {

    private final DynamoDbTable<DeviceReputationItem> table;

    public DeviceReputationRepository(DynamoDbEnhancedClient enhancedClient, AwsProperties properties) {
        this.table = enhancedClient.table(
                properties.getDynamo().getDeviceReputationsTable(),
                TableSchema.fromBean(DeviceReputationItem.class)
        );
    }

    public void save(DeviceReputationItem item) {
        table.putItem(item);
    }

    public Optional<DeviceReputationItem> findByDeviceId(String deviceId) {
        return Optional.ofNullable(table.getItem(Key.builder().partitionValue(deviceId).build()));
    }
}
