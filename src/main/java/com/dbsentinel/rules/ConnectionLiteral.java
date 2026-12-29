package com.dbsentinel.rules;

import java.util.regex.Pattern;

final class ConnectionLiteral {
    private ConnectionLiteral() {}

    private static final Pattern URI = Pattern.compile(
        "(?i)^(?:jdbc:)?(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\\+srv)?|sqlserver|oracle|redis)://[^/@: ]+:[^/@ ]+@");
    private static final Pattern PASSWORD = Pattern.compile(
        "(?i)(?:^|[;?&\\s])(?:password|pwd)\\s*=\\s*[^\\s;&]+");
    private static final Pattern CONNECTION = Pattern.compile(
        "(?i)(?:jdbc:|://|(?:server|host|data source|database|uid|user id)\\s*=)");

    static boolean matches(String token) {
        if (token.length() < 3 || !token.startsWith("'")) return false;
        String value = token.substring(1, token.length() - 1);
        return URI.matcher(value).find()
            || (CONNECTION.matcher(value).find() && PASSWORD.matcher(value).find());
    }
}
