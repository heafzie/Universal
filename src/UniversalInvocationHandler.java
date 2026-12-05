package com.universal.inspector;

import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Method;

public class UniversalInvocationHandler implements InvocationHandler {
    private final Object originalCallback;

    public UniversalInvocationHandler(Object orig) {
        this.originalCallback = orig;
    }

    @Override
    public native Object invoke(Object proxy, Method method, Object[] args) throws Throwable;
}
