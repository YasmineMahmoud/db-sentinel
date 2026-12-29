package com.dbsentinel.rules;

import com.dbsentinel.model.Finding;
import com.dbsentinel.model.RuleId;
import com.dbsentinel.parser.ParsedStatement;
import java.util.Optional;
import org.springframework.stereotype.Component;

@Component
public final class WildcardHostRule implements SecurityRule {
    @Override
    public Optional<Finding> check(ParsedStatement p) {
        if (p.accountStatement() && wildcard(p)) {
            return Optional.of(new Finding(RuleId.WILDCARD_HOST, p.line(),
                "Check which clients should connect and restrict the host pattern."));
        }
        return Optional.empty();
    }

    private boolean wildcard(ParsedStatement p) {
        for (int i = 1; i < p.tokens().size(); i++) {
            if (p.at(i - 1, "@") && p.token(i).contains("%")) return true;
        }
        return false;
    }
}
