package com.dbsentinel.rules;

import com.dbsentinel.model.Finding;
import com.dbsentinel.parser.ParsedStatement;
import java.util.Optional;

public interface SecurityRule {
    Optional<Finding> check(ParsedStatement parsed);
}
