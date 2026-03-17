package com.example.iotsecurity.persistence.dynamodb;

import com.example.iotsecurity.config.AwsProperties;
import org.springframework.stereotype.Repository;
import software.amazon.awssdk.enhanced.dynamodb.DynamoDbEnhancedClient;
import software.amazon.awssdk.enhanced.dynamodb.DynamoDbTable;
import software.amazon.awssdk.enhanced.dynamodb.Key;
import software.amazon.awssdk.enhanced.dynamodb.TableSchema;

import java.util.Optional;

@Repository
public class DeviceProfileRepository {

    private final DynamoDbTable<DeviceProfileItem> table;

    public DeviceProfileRepository(DynamoDbEnhancedClient enhancedClient, AwsProperties properties) {
        this.table = enhancedClient.table(
                properties.getDynamo().getDeviceProfilesTable(),
                TableSchema.fromBean(DeviceProfileItem.class)
        );
    }

    public void save(DeviceProfileItem item) {
        table.putItem(item);
    }

    public Optional<DeviceProfileItem> findByDeviceId(String deviceId) {
        return Optional.ofNullable(table.getItem(Key.builder().partitionValue(deviceId).build()));
    }
}
