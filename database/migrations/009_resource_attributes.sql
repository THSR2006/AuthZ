CREATE TABLE resource_attributes(
    resource_type VARBINARY(256) NOT NULL,
    resource_id BIGINT NOT NULL,

    attributes JSON NOT NULL,
    
    PRIMARY KEY (resource_type, resource_id)
) ENGINE=InnoDB;
