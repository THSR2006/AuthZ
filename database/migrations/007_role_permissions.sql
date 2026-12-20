CREATE TABLE role_permissions(
    role_id BIGINT NOT NULL,

    action_id BIGINT NOT NULL,
    resource_type VARBINARY(256) NOT NULL,
    resource_id BIGINT NOT NULL,
    
    PRIMARY KEY (role_id, action_id, resource_type, resource_id),
    FOREIGN KEY (role_id) REFERENCES roles(id),
    FOREIGN KEY (action_id) REFERENCES actions(id)
) ENGINE=InnoDB;
