CREATE TABLE audit_logs(
    id BIGINT PRIMARY KEY AUTO_INCREMENT,
    occurred_at TIMESTAMP(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),

    actor VARCHAR(32) NOT NULL,
    operation VARCHAR(48) NOT NULL,
    outcome ENUM('ALLOWED', 'DENIED', 'FAILED') NOT NULL,
    reason VARCHAR(64) NOT NULL,
    
    http_status SMALLINT UNSIGNED NOT NULL,
    target JSON NOT NULL,

    INDEX idx_audit_actor (actor, occurred_at),
    INDEX idx_audit_time (occurred_at)
) ENGINE=InnoDB;
