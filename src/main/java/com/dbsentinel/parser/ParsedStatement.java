package com.dbsentinel.parser;

import java.util.List;
import net.sf.jsqlparser.statement.Statement;
import net.sf.jsqlparser.statement.UnsupportedStatement;

public record ParsedStatement(Statement statement, int line, List<String> tokens) {
    public ParsedStatement {
        tokens = List.copyOf(tokens);
    }

    public boolean limited() {
        return statement instanceof UnsupportedStatement;
    }

    public String token(int index) {
        return index >= 0 && index < tokens.size() ? tokens.get(index) : "";
    }

    public boolean at(int index, String... words) {
        for (String word : words) {
            if (!word.equalsIgnoreCase(token(index++))) return false;
        }
        return true;
    }

    public int find(String word) {
        for (int i = 0; i < tokens.size(); i++) {
            if (word.equalsIgnoreCase(token(i))) return i;
        }
        return -1;
    }

    public boolean contains(String... words) {
        for (int i = 0; i <= tokens.size() - words.length; i++) {
            if (at(i, words)) return true;
        }
        return false;
    }

    public boolean grants(String... names) {
        if (!at(0, "GRANT")) return false;
        int end = find("ON");
        if (end < 0) end = find("TO");
        for (int i = 1; i < end; i++) {
            for (String name : names) {
                if (at(i, name)) return true;
            }
        }
        return false;
    }

    public boolean accountStatement() {
        return at(0, "CREATE", "USER") || at(0, "ALTER", "USER")
            || at(0, "CREATE", "ROLE") || at(0, "ALTER", "ROLE") || at(0, "GRANT");
    }
}
