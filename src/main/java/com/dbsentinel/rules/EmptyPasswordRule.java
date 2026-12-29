package com.dbsentinel.rules;

import com.dbsentinel.model.Finding;
import com.dbsentinel.model.RuleId;
import com.dbsentinel.parser.ParsedStatement;
import java.util.Optional;
import org.springframework.stereotype.Component;

@Component
public final class EmptyPasswordRule implements SecurityRule {
    @Override
    public Optional<Finding> check(ParsedStatement p) {
        if (CredentialSupport.hasLiteral(p, true)) {
            return Optional.of(new Finding(RuleId.EMPTY_PASSWORD, p.line(),
                "Remove the empty password and require an approved authentication method."));
        }
        return Optional.empty();
    }
}
