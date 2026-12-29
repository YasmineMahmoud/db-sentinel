package com.dbsentinel.rules;

import com.dbsentinel.model.Finding;
import com.dbsentinel.model.RuleId;
import com.dbsentinel.parser.ParsedStatement;
import java.util.Optional;
import net.sf.jsqlparser.expression.StringValue;
import org.springframework.stereotype.Component;

@Component
public final class PasswordInsertRule implements SecurityRule {
    private final SensitivePolicy policy;

    public PasswordInsertRule(SensitivePolicy policy) {
        this.policy = policy;
    }

    @Override
    public Optional<Finding> check(ParsedStatement p) {
        if (InsertValues.any(p.statement(), (column, value) -> policy.passwordColumns().contains(column)
                && value instanceof StringValue s && looksPlain(s.getValue()))) {
            return Optional.of(new Finding(RuleId.PASSWORD_INSERT, p.line(),
                "Check whether the literal is plaintext. Store a salted password hash and remove real passwords from scripts."));
        }
        return Optional.empty();
    }

    private boolean looksPlain(String value) {
        return InsertValues.literal(value) && !value.startsWith("$argon2")
            && !value.startsWith("$2a$") && !value.startsWith("$2b$") && !value.startsWith("$2y$")
            && !value.startsWith("pbkdf2_");
    }
}
