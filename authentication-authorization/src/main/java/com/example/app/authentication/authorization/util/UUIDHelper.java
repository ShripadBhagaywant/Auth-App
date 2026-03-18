package com.example.app.authentication.authorization.util;

import com.example.app.authentication.authorization.exception.ResourceNotFoundException;
import lombok.experimental.UtilityClass;
import lombok.extern.slf4j.Slf4j;

import java.util.UUID;

@UtilityClass
@Slf4j
public class UUIDHelper {

    public static UUID parseUUID(String uuid)
    {
        try {
            return UUID.fromString(uuid);
        } catch (IllegalArgumentException e) {
            log.error("Invalid UUID format: {}", uuid);
            throw new ResourceNotFoundException("User is not found with this ID: " + uuid);
        }
    }
}
