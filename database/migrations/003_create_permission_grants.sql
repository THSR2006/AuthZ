CREATE TABLE permission_grants(
    id BIGINT PRIMARY KEY AUTO_INCREMENT,

    grantor_id BIGINT NOT NULL, -- who granted the permission
    grantee_id BIGINT NOT NULL, -- who got the granted permission

    action_id BIGINT NOT NULL,
    
    resource_id BIGINT NOT NULL,
    resource_type VARCHAR(64) NOT NULL,

    parent_grant_id BIGINT NULL,
    
    can_delegate BOOLEAN NOT NULL DEFAULT FALSE,

    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    expires_at TIMESTAMP NOT NULL,
    revoked_at TIMESTAMP NULL DEFAULT NULL,

    FOREIGN KEY(grantor_id) REFERENCES principals(id),
    FOREIGN KEY(grantee_id) REFERENCES principals(id),
    FOREIGN KEY (action_id) REFERENCES actions(id),
    FOREIGN KEY(parent_grant_id) REFERENCES permission_grants(id),

    INDEX idx_check (grantee_id, resource_type, resource_id, action_id),

    CHECK (expires_at > created_at)
) ENGINE=InnoDB;