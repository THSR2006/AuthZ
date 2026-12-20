CREATE TABLE principals(
    id BIGINT PRIMARY KEY AUTO_INCREMENT,
    
    external_id VARCHAR(128) NOT NULL,
    principal_type ENUM('USER', 'SERVICE', 'AI_AGENT') NOT NULL,

    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    disabled_at TIMESTAMP NULL DEFAULT NULL,

    UNIQUE (principal_type, external_id)
);