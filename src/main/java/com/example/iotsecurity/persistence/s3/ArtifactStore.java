package com.example.iotsecurity.persistence.s3;

public interface ArtifactStore {
    String putJson(String key, Object payload);
}
