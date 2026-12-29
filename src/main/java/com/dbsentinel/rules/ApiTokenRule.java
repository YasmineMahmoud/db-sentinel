package com.dbsentinel.rules;

import com.dbsentinel.model.Finding;
import com.dbsentinel.model.RuleId;
import com.dbsentinel.parser.ParsedStatement;
import java.util.Optional;
import net.sf.jsqlparser.expression.StringValue;
import java.util.regex.Pattern;
import org.springframework.stereotype.Component;

@Component
public final class ApiTokenRule implements SecurityRule {
    private final SensitivePolicy policy;

    public ApiTokenRule(SensitivePolicy policy) {
        this.policy = policy;
    }

    @Override
    public Optional<Finding> check(ParsedStatement p) {
        if (InsertValues.any(p.statement(), (column, value) -> policy.tokenColumns().contains(column)
                && value instanceof StringValue s && InsertValues.literal(s.getValue()))
                || embeddedToken(p)) {
            return Optional.of(new Finding(RuleId.API_TOKEN, p.line(),
                "Remove embedded tokens, rotate real secrets and use a secret manager."));
        }
        return Optional.empty();
    }

    private static final Pattern TOKEN = Pattern.compile(
        "(?i)(?:gh[pousr]_[a-z0-9]{30,}|github_pat_[a-z0-9_]{40,}|sk_(?:live|test)_[a-z0-9]{16,}|bearer +[a-z0-9._~-]{16,})");

    private boolean embeddedToken(ParsedStatement p) {
        for (int i = 0; i < p.tokens().size(); i++) {
            String token = p.token(i);
            if (token.length() < 3 || !token.startsWith("'")) continue;
            String value = token.substring(1, token.length() - 1);
            if (TOKEN.matcher(value).find()) return true;
            if (p.at(i - 1, "=") && policy.tokenColumns().contains(SensitivePolicy.name(p.token(i - 2)))
                    && InsertValues.literal(value)) return true;
        }
        return false;
    }
}
