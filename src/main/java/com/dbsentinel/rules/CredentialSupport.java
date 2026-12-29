package com.dbsentinel.rules;

import com.dbsentinel.parser.ParsedStatement;

final class CredentialSupport {
    private CredentialSupport() {}

    static boolean hasLiteral(ParsedStatement p, boolean empty) {
        if (!p.accountStatement() && !p.at(0, "SET", "PASSWORD")) return false;
        for (int i = 0; i < p.tokens().size(); i++) {
            boolean marker = p.at(i, "IDENTIFIED", "BY") || p.at(i, "IDENTIFIED", "WITH")
                || p.at(i, "PASSWORD");
            if (!marker) continue;
            int start = i + 1;
            if (p.at(i, "IDENTIFIED", "WITH")) {
                if (!p.at(i + 3, "BY")) continue;
                start = i + 4;
            } else if (p.at(i, "IDENTIFIED", "BY")) {
                start = i + 2;
            } else if (p.at(0, "SET", "PASSWORD")) {
                start = p.find("=") + 1;
            }
            if (p.at(start, "=")) start++;
            if (p.at(start, "PASSWORD", "(")) start += 2;
            String value = p.token(start);
            if (value.length() >= 2 && (value.startsWith("'") || value.startsWith("\""))
                    && (value.length() == 2) == empty) return true;
        }
        return false;
    }
}
