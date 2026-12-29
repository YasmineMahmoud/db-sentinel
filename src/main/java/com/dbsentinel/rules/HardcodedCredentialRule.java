package com.dbsentinel.rules;

import com.dbsentinel.model.Finding;
import com.dbsentinel.model.RuleId;
import com.dbsentinel.parser.ParsedStatement;
import java.util.Optional;
import org.springframework.stereotype.Component;

@Component
public final class HardcodedCredentialRule implements SecurityRule {
    @Override
    public Optional<Finding> check(ParsedStatement p) {
        if (CredentialSupport.hasLiteral(p, false)) {
            return Optional.of(new Finding(RuleId.HARDCODED_CREDENTIAL, p.line(),
                "Supply the credential through a secret manager and rotate exposed credentials."));
        }
        return Optional.empty();
    }
}
