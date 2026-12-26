-- PRD 0067 B-10: a member reads the audit records of administrators who looked at their Mail settings (a diagnosis or
-- a check of a sender), which name the member as the target. Other actions' targets are accounts and submissions.
CREATE INDEX mail_audit_viewed ON mail_audit (organization, target, occurred_at DESC)
    WHERE action IN ('settings.diagnosis.read', 'settings.lookup.read');
