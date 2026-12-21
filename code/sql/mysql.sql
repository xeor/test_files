-- MySQL: backtick identifiers, AUTO_INCREMENT, ENGINE, ON DUPLICATE KEY UPDATE, LIMIT offset,count, # comment
CREATE TABLE `country` (
    `id` INT UNSIGNED NOT NULL AUTO_INCREMENT,
    `name` VARCHAR(64) NOT NULL,
    `population` BIGINT NOT NULL,
    PRIMARY KEY (`id`),
    UNIQUE KEY `name` (`name`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
# hash comment
INSERT INTO `country` (`name`, `population`) VALUES ('norway', 5000000) ON DUPLICATE KEY UPDATE `population` = VALUES(`population`);
SELECT `name`, IFNULL(`population`, 0) AS pop FROM `country` ORDER BY pop DESC LIMIT 10, 5;
SELECT GROUP_CONCAT(`name` ORDER BY `name` SEPARATOR ';') FROM `country`;
