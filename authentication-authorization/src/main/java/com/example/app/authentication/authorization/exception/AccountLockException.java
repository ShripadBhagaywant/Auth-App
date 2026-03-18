package com.example.app.authentication.authorization.exception;

public class AccountLockException extends RuntimeException {

    public AccountLockException(String message) {
        super(message);
    }
}
