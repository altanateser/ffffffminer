package com.ffffff.miner.testing;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.BurpSuiteEdition;

import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.function.Function;

/**
 * A recording stand-in for {@link MontoyaApi}, built from dynamic proxies.
 *
 * <p>Burp supplies the only real implementation, so without this there is no way to
 * exercise extension bootstrap outside a running Burp. Every sub-API
 * ({@code logging()}, {@code userInterface()}, ...) is proxied recursively, calls are
 * recorded, and individual methods can be overridden by {@code "Interface.method"} key.
 *
 * <p>This does not replace loading the jar into Burp - it cannot catch classloader or
 * threading problems specific to Burp's runtime - but it catches the large class of
 * bugs where bootstrap throws, skips a registration, or mishandles a null.
 */
public final class FakeMontoya implements InvocationHandler {

    private final Map<String, Function<Object[], Object>> overrides;
    private final List<String> calls;
    private final Map<String, List<Object[]>> arguments;

    private FakeMontoya(Map<String, Function<Object[], Object>> overrides,
                        List<String> calls,
                        Map<String, List<Object[]>> arguments) {
        this.overrides = overrides;
        this.calls = calls;
        this.arguments = arguments;
    }

    public static Builder builder() {
        return new Builder();
    }

    public static final class Builder {
        private final Map<String, Function<Object[], Object>> overrides = new HashMap<>();

        /** Overrides a method, keyed as {@code "SimpleInterfaceName.methodName"}. */
        public Builder on(String key, Function<Object[], Object> impl) {
            overrides.put(key, impl);
            return this;
        }

        public Builder edition(BurpSuiteEdition edition) {
            return on("Version.edition", args -> edition);
        }

        public Builder versionText(String text) {
            return on("Version.toString", args -> text);
        }

        public Recording build() {
            List<String> calls = Collections.synchronizedList(new ArrayList<>());
            Map<String, List<Object[]>> arguments = Collections.synchronizedMap(new HashMap<>());
            FakeMontoya handler = new FakeMontoya(overrides, calls, arguments);
            MontoyaApi api = (MontoyaApi) Proxy.newProxyInstance(
                    MontoyaApi.class.getClassLoader(),
                    new Class<?>[]{MontoyaApi.class},
                    handler);
            return new Recording(api, calls, arguments);
        }
    }

    /** The proxied API plus everything that was called on it. */
    public record Recording(MontoyaApi api, List<String> calls, Map<String, List<Object[]>> arguments) {

        public boolean sawCall(String key) {
            return calls.contains(key);
        }

        public long countCalls(String key) {
            return calls.stream().filter(key::equals).count();
        }

        /** Arguments of the first call to {@code key}, if it happened. */
        public Optional<Object[]> firstArgs(String key) {
            List<Object[]> recorded = arguments.get(key);
            return (recorded == null || recorded.isEmpty())
                    ? Optional.empty()
                    : Optional.of(recorded.get(0));
        }

        /** Arguments of every call to {@code key}, in order. */
        public List<Object[]> allArgs(String key) {
            List<Object[]> recorded = arguments.get(key);
            return recorded == null ? List.of() : recorded;
        }

        /** Every logged line, in order. */
        public List<String> output() {
            List<Object[]> logged = arguments.get("Logging.logToOutput");
            List<String> lines = new ArrayList<>();
            if (logged != null) {
                for (Object[] a : logged) {
                    if (a != null && a.length > 0 && a[0] != null) {
                        lines.add(a[0].toString());
                    }
                }
            }
            return lines;
        }

        public List<String> errors() {
            List<Object[]> logged = arguments.get("Logging.logToError");
            List<String> lines = new ArrayList<>();
            if (logged != null) {
                for (Object[] a : logged) {
                    if (a != null && a.length > 0 && a[0] != null) {
                        lines.add(a[0].toString());
                    }
                }
            }
            return lines;
        }
    }

    @Override
    public Object invoke(Object proxy, Method method, Object[] args) {
        Class<?> owner = method.getDeclaringClass();
        String key = owner.getSimpleName() + "." + method.getName();

        // Object methods must not be recorded as API calls or recursed into.
        //
        // Note: java.lang.reflect.Proxy always reports Object as the declaring class for
        // hashCode/equals/toString, even when an interface redeclares them -- and
        // Montoya's Version does redeclare toString(). So resolve a toString override
        // against the interface the proxy was created for, not against `owner`.
        if (owner == Object.class) {
            return switch (method.getName()) {
                case "hashCode" -> System.identityHashCode(proxy);
                case "equals" -> proxy == (args == null ? null : args[0]);
                default -> proxyToString(proxy);
            };
        }

        calls.add(key);
        arguments.computeIfAbsent(key, k -> Collections.synchronizedList(new ArrayList<>()))
                .add(args);

        Function<Object[], Object> override = overrides.get(key);
        if (override != null) {
            return override.apply(args);
        }
        return defaultFor(method.getReturnType());
    }

    private String proxyToString(Object proxy) {
        for (Class<?> iface : proxy.getClass().getInterfaces()) {
            Function<Object[], Object> override = overrides.get(iface.getSimpleName() + ".toString");
            if (override != null) {
                Object result = override.apply(new Object[0]);
                return (result == null) ? "" : result.toString();
            }
        }
        return "FakeMontoya";
    }

    private Object defaultFor(Class<?> type) {
        if (type == void.class || type == Void.class) {
            return null;
        }
        if (type == boolean.class || type == Boolean.class) {
            return Boolean.FALSE;
        }
        if (type == int.class || type == Integer.class) {
            return 0;
        }
        if (type == long.class || type == Long.class) {
            return 0L;
        }
        if (type == short.class || type == Short.class) {
            return (short) 0;
        }
        if (type == byte.class || type == Byte.class) {
            return (byte) 0;
        }
        if (type == double.class || type == Double.class) {
            return 0d;
        }
        if (type == float.class || type == Float.class) {
            return 0f;
        }
        if (type == char.class || type == Character.class) {
            return ' ';
        }
        if (type == String.class) {
            return "";
        }
        if (type.isEnum()) {
            Object[] constants = type.getEnumConstants();
            return (constants.length == 0) ? null : constants[0];
        }
        if (type == java.util.List.class) {
            return List.of();
        }
        if (type == java.util.Set.class) {
            return java.util.Set.of();
        }
        if (type == java.util.Map.class) {
            return Map.of();
        }
        if (type == Optional.class) {
            return Optional.empty();
        }
        if (type.isInterface()) {
            // Recurse: api.userInterface() must itself be a working stand-in.
            return Proxy.newProxyInstance(type.getClassLoader(), new Class<?>[]{type}, this);
        }
        return null;
    }
}
