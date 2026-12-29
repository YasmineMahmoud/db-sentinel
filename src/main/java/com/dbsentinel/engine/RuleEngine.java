package com.dbsentinel.engine;

import java.util.List;
import java.util.Optional;
import com.dbsentinel.model.ScanResult;
import com.dbsentinel.rules.SecurityRule;
import com.dbsentinel.parser.ParsedStatement;
import org.springframework.stereotype.Component;

@Component
public final class RuleEngine {
    private final List<SecurityRule> rules;

    public RuleEngine(List<SecurityRule> rules) {
        this.rules = List.copyOf(rules);
    }

    public ScanResult analyze(String filename, List<ParsedStatement> statements) {
        var findings = statements.stream()
            .flatMap(statement -> rules.stream().map(rule -> rule.check(statement)))
            .flatMap(Optional::stream).toList();
        long limited = statements.stream().filter(ParsedStatement::limited).count();
        return new ScanResult(filename, statements.size(), limited, findings);
    }
}
