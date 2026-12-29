package com.dbsentinel.parser;

import net.sf.jsqlparser.JSQLParserException;
import net.sf.jsqlparser.parser.*;
import net.sf.jsqlparser.statement.UnsupportedStatement;
import java.util.ArrayList;
import java.util.Locale;
import java.util.List;
import org.springframework.stereotype.Component;

@Component
public final class SqlParser {
    public List<ParsedStatement> parse(String sql) throws JSQLParserException {
        var parser = CCJSqlParserUtil.newParser(sql);
        var results = new ArrayList<ParsedStatement>();
        try {
            while (parser.getToken(1).kind != 0) {
                var first = parser.getToken(1);
                if (";".equals(first.image)) {
                    parser.getNextToken();
                    continue;
                }
                // Some vendor commands lack a reliable AST. Use the lexer so
                // quoted semicolons and comments cannot split a statement.
                if (tokenReview(first.image, parser.getToken(2).image)) {
                    var tokens = new ArrayList<String>();
                    while (parser.getToken(1).kind != 0 && !";".equals(parser.getToken(1).image)) {
                        tokens.add(parser.getNextToken().image);
                    }
                    results.add(new ParsedStatement(new UnsupportedStatement(tokens), first.beginLine, tokens));
                    continue;
                }
                var statement = parser.SingleStatement();
                if (statement instanceof UnsupportedStatement) {
                    throw new JSQLParserException("Unsupported statement");
                }
                // Keep lexer boundaries for checks on literals and ALTER clauses.
                var tokens = new ArrayList<String>();
                for (Token t = first; t != null; t = t.next) {
                    tokens.add(t.image);
                    if (t == parser.getToken(0)) break;
                }
                results.add(new ParsedStatement(statement, first.beginLine, tokens));
                var next = parser.getToken(1);
                if (next.kind != 0 && !";".equals(next.image)) {
                    throw new JSQLParserException("Expected a semicolon");
                }
            }
        } catch (ParseException | TokenMgrException e) {
            throw new JSQLParserException(e);
        }
        if (results.isEmpty()) throw new JSQLParserException("No statements");
        return results;
    }

    private boolean tokenReview(String first, String second) {
        return switch (first.toUpperCase(Locale.ROOT)) {
            case "GRANT", "PREPARE", "EXECUTE", "EXEC" -> true;
            case "DROP" -> "DATABASE".equalsIgnoreCase(second) || "USER".equalsIgnoreCase(second);
            case "DISABLE" -> "TRIGGER".equalsIgnoreCase(second);
            case "ALTER" -> "TABLE".equalsIgnoreCase(second) || "TRIGGER".equalsIgnoreCase(second)
                || "USER".equalsIgnoreCase(second) || "ROLE".equalsIgnoreCase(second);
            case "CREATE" -> "USER".equalsIgnoreCase(second) || "ROLE".equalsIgnoreCase(second);
            case "SET" -> true;
            default -> false;
        };
    }
}
