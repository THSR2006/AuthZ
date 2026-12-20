CREATE TABLE principal_attributes(
    principal_id BIGINT PRIMARY KEY,

    attributes JSON NOT NULL,
    
    FOREIGN KEY (principal_id) REFERENCES principals(id)
) ENGINE=InnoDB;
