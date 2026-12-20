CREATE TABLE roles(
    id BIGINT AUTO_INCREMENT PRIMARY KEY,

    name VARCHAR(64) NOT NULL UNIQUE,
    parent_role_id BIGINT NULL,
    
    FOREIGN KEY (parent_role_id) REFERENCES roles(id)
) ENGINE=InnoDB;
