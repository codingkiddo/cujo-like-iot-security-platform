package com.example.iotsecurity.common;

public final class DeviceIds {

    private DeviceIds() {
    }

    public static String deviceId(String siteId, String mac) {
        return siteId + "#" + mac.toUpperCase();
    }
}
