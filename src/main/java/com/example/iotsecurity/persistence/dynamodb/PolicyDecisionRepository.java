package com.example.iotsecurity.persistence.dynamodb;

import com.example.iotsecurity.config.AwsProperties;
import org.springframework.stereotype.Repository;
import software.amazon.awssdk.enhanced.dynamodb.DynamoDbEnhancedClient;
import software.amazon.awssdk.enhanced.dynamodb.DynamoDbTable;
import software.amazon.awssdk.enhanced.dynamodb.model.QueryConditional;
import software.amazon.awssdk.enhanced.dynamodb.model.QueryEnhancedRequest;
import software.amazon.awssdk.enhanced.dynamodb.TableSchema;

import java.util.List;

@Repository
public class PolicyDecisionRepository {

    private final DynamoDbTable<PolicyDecisionItem> table;

    public PolicyDecisionRepository(DynamoDbEnhancedClient enhancedClient, AwsProperties properties) {
        this.table = enhancedClient.table(
                properties.getDynamo().getPolicyDecisionsTable(),
                TableSchema.fromBean(PolicyDecisionItem.class)
        );
    }

    public void save(PolicyDecisionItem item) {
        table.putItem(item);
    }

    public List<PolicyDecisionItem> findRecentByDeviceId(String deviceId, int limit) {
        QueryEnhancedRequest request = QueryEnhancedRequest.builder()
                .queryConditional(QueryConditional.keyEqualTo(key -> key.partitionValue(deviceId)))
                .scanIndexForward(false)
                .limit(limit)
                .build();

        return table.query(request)
                .stream()
                .flatMap(page -> page.items().stream())
                .toList();
    }
}
