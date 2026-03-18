package com.example.app.authentication.authorization.util;

import java.time.LocalDateTime;

public record APIError(
        LocalDateTime timeStamp,
        String status,
        String error,
        String message,
        String path,
        Integer traceId
) {

    public static APIError of(LocalDateTime timeStamp, String status , String error, String message,String path , Integer traceId )
    {
        return new APIError(timeStamp,status,error,message,path,traceId);
    }
}

