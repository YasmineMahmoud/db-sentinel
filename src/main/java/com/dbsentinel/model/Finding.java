package com.dbsentinel.model;

// Evidence values and SQL fragments must never enter this response model.
public record Finding(String ruleId, RuleCategory category, String title, Severity severity,
                      Confidence confidence, String cwe, int line, String advice) {
    public Finding(RuleId rule, int line, String advice) {
        this(rule.id(), rule.category(), rule.title(), rule.severity(),
             rule.confidence(), rule.cwe(), line, advice);
    }
}
