package com.example.app.authentication.authorization.exception;

public class ResourceNotFoundException extends  RuntimeException{

    public  ResourceNotFoundException(String msg)
    {
        super(msg);
    }
}
