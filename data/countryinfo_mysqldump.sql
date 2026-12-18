-- MySQL dump
--
-- Host: localhost    Database: test_files

/*!40101 SET @OLD_CHARACTER_SET_CLIENT=@@CHARACTER_SET_CLIENT */;
/*!40101 SET NAMES utf8mb4 */;
/*!40014 SET @OLD_FOREIGN_KEY_CHECKS=@@FOREIGN_KEY_CHECKS, FOREIGN_KEY_CHECKS=0 */;

DROP TABLE IF EXISTS `countryinfo`;
CREATE TABLE `countryinfo` (
  `country` varchar(64) NOT NULL,
  `population` bigint NOT NULL,
  `data_age` date DEFAULT NULL,
  `languages` varchar(255) DEFAULT NULL,
  PRIMARY KEY (`country`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

LOCK TABLES `countryinfo` WRITE;
INSERT INTO `countryinfo` VALUES
('china',135404000,'2012-12-31','chinese, mongolian, tibetan, uyghur, zhuang'),
('india',1210569573,'2011-03-01','hindi, english'),
('usa',316116000,'2013-06-25','english'),
('indonesia',237641326,'2010-05-01','indonesian'),
('brazil',193946886,'2012-07-01','portuguese');
UNLOCK TABLES;

/*!40014 SET FOREIGN_KEY_CHECKS=@OLD_FOREIGN_KEY_CHECKS */;
/*!40101 SET CHARACTER_SET_CLIENT=@OLD_CHARACTER_SET_CLIENT */;

-- Dump completed
