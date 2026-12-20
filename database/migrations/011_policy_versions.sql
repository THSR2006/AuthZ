CREATE TABLE policy_versions(
    policy_id BIGINT NOT NULL,
    version INT UNSIGNED NOT NULL,
    effect ENUM('ALLOW','DENY') NOT NULL,
    conditions JSON NOT NULL,
    created_at TIMESTAMP(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    PRIMARY KEY (policy_id, version),
    FOREIGN KEY (policy_id) REFERENCES policies(id)
) ENGINE=InnoDB;
