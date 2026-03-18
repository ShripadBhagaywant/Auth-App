package com.example.app.authentication.authorization.exception;

public class DuplicateResourceException extends RuntimeException {

    public DuplicateResourceException(String msg)
    {
        super(msg);
    }
}
