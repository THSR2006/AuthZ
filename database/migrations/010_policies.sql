CREATE TABLE policies(
    id BIGINT AUTO_INCREMENT PRIMARY KEY,

    name VARCHAR(64) NOT NULL UNIQUE,
    action_id BIGINT NOT NULL,
    resource_type VARBINARY(256) NOT NULL,
    active_version INT UNSIGNED NULL,

    INDEX policy_scope(action_id, resource_type),
    
    FOREIGN KEY (action_id) REFERENCES actions(id)
) ENGINE=InnoDB;
