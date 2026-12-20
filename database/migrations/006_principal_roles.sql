CREATE TABLE principal_roles(
    principal_id BIGINT NOT NULL,
    role_id BIGINT NOT NULL,

    PRIMARY KEY (principal_id, role_id),
    FOREIGN KEY (principal_id) REFERENCES principals(id),
    FOREIGN KEY (role_id) REFERENCES roles(id)
    
) ENGINE=InnoDB;
