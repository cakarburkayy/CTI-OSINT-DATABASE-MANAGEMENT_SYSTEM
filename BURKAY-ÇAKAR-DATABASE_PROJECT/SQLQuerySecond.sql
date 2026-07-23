/* -------------------------------------------------------
   PROJE: Cyber Threat Intelligence (CTI) Platform
   AÞAMA: Veritabaný Kurulumu ve Veri Giriþi (Full Script)
   -------------------------------------------------------
*/

USE master;
GO

-- Eðer veritabaný zaten varsa, baðlantýlarý kopar ve sil (Temiz Kurulum için)
IF EXISTS (SELECT * FROM sys.databases WHERE name = 'CTI_Platform')
BEGIN
    ALTER DATABASE CTI_Platform SET SINGLE_USER WITH ROLLBACK IMMEDIATE;
    DROP DATABASE CTI_Platform;
END
GO

-- 1. Veritabanýný Oluþtur
CREATE DATABASE CTI_Platform;
GO

USE CTI_Platform;
GO

-- =============================================
-- BÖLÜM 1: TABLO OLUÞTURMA (DDL)
-- =============================================

-- Table: Analysts
CREATE TABLE analysts (
    analyst_id INT IDENTITY(1,1) PRIMARY KEY,
    full_name NVARCHAR(100) NOT NULL,
    email VARCHAR(100) NOT NULL UNIQUE,
    role NVARCHAR(50) NOT NULL
);
GO

-- Table: Threat Actors
CREATE TABLE threat_actors (
    actor_id INT IDENTITY(1,1) PRIMARY KEY,
    actor_name NVARCHAR(100) NOT NULL UNIQUE,
    origin_country NVARCHAR(50),
    description NVARCHAR(MAX)
);
GO

-- Table: Malwares
CREATE TABLE malwares (
    malware_id INT IDENTITY(1,1) PRIMARY KEY,
    malware_name NVARCHAR(100) NOT NULL,
    type NVARCHAR(50) NOT NULL, 
    first_seen_date DATETIME DEFAULT GETDATE()
);
GO

-- Table: Indicators (IOCs)
CREATE TABLE indicators (
    indicator_id INT IDENTITY(1,1) PRIMARY KEY,
    ioc_value VARCHAR(255) NOT NULL, 
    ioc_type VARCHAR(20) NOT NULL,   
    created_at DATETIME DEFAULT GETDATE() NOT NULL
);
GO

-- Table: Incidents
CREATE TABLE incidents (
    incident_id INT IDENTITY(1,1) PRIMARY KEY,
    title NVARCHAR(200) NOT NULL,
    description NVARCHAR(MAX),
    severity VARCHAR(20) NOT NULL CHECK (severity IN ('Low', 'Medium', 'High')),
    incident_date DATETIME NOT NULL
);
GO

-- Table: Reports (FKs: Analysts, Incidents)
CREATE TABLE reports (
    report_id INT IDENTITY(1,1) PRIMARY KEY,
    analyst_id INT NOT NULL,
    incident_id INT NOT NULL,
    title NVARCHAR(200) NOT NULL,
    content NVARCHAR(MAX) NOT NULL,
    published_date DATETIME DEFAULT GETDATE(),
    CONSTRAINT FK_Reports_Analysts FOREIGN KEY (analyst_id) REFERENCES analysts(analyst_id),
    CONSTRAINT FK_Reports_Incidents FOREIGN KEY (incident_id) REFERENCES incidents(incident_id)
);
GO

-- Table: Incident_Indicators (Bridge Table)
CREATE TABLE incident_indicators (
    incident_id INT NOT NULL,
    indicator_id INT NOT NULL,
    PRIMARY KEY (incident_id, indicator_id),
    CONSTRAINT FK_IncInd_Incident FOREIGN KEY (incident_id) REFERENCES incidents(incident_id),
    CONSTRAINT FK_IncInd_Indicator FOREIGN KEY (indicator_id) REFERENCES indicators(indicator_id)
);
GO

-- Table: Incident_Attributions (Bridge Table)
CREATE TABLE incident_attributions (
    incident_id INT NOT NULL,
    actor_id INT NOT NULL,
    PRIMARY KEY (incident_id, actor_id),
    CONSTRAINT FK_IncAttr_Incident FOREIGN KEY (incident_id) REFERENCES incidents(incident_id),
    CONSTRAINT FK_IncAttr_Actor FOREIGN KEY (actor_id) REFERENCES threat_actors(actor_id)
);
GO

-- Table: Actor_Malwares (Bridge Table)
CREATE TABLE actor_malwares (
    actor_id INT NOT NULL,
    malware_id INT NOT NULL,
    PRIMARY KEY (actor_id, malware_id),
    CONSTRAINT FK_ActMal_Actor FOREIGN KEY (actor_id) REFERENCES threat_actors(actor_id),
    CONSTRAINT FK_ActMal_Malware FOREIGN KEY (malware_id) REFERENCES malwares(malware_id)
);
GO

-- =============================================
-- BÖLÜM 2: VERÝ GÝRÝÞÝ (DML)
-- =============================================

-- 1. Analysts
INSERT INTO analysts (full_name, email, role) VALUES
('John Smith', 'john.smith@cyberdef.com', 'Senior Analyst'),
('Alice Wonderland', 'alice.w@cyberdef.com', 'Threat Hunter'),
('Bob Builder', 'bob.b@cyberdef.com', 'Incident Responder'),
('Charlie Root', 'charlie.r@cyberdef.com', 'SOC Manager'),
('Eve Adams', 'eve.adams@cyberdef.com', 'Malware Analyst'),
('Dave Bowman', 'dave.b@cyberdef.com', 'Junior Analyst'),
('Grace Hopper', 'grace.h@cyberdef.com', 'Intel Specialist'),
('Frank Castle', 'frank.c@cyberdef.com', 'Forensic Investigator'),
('Heidi Klum', 'heidi.k@cyberdef.com', 'Security Engineer'),
('Ivan Drago', 'ivan.d@cyberdef.com', 'Red Teamer');

-- 2. Threat Actors
INSERT INTO threat_actors (actor_name, origin_country, description) VALUES
('APT29', 'Russia', 'Also known as Cozy Bear, targets government networks.'),
('APT28', 'Russia', 'Fancy Bear, associated with military intelligence.'),
('Lazarus Group', 'North Korea', 'State-sponsored group, linked to WannaCry.'),
('Equation Group', 'USA', 'Sophisticated group suspected to be tied to NSA.'),
('OilRig', 'Iran', 'Targets Middle Eastern government organizations.'),
('Deep Panda', 'China', 'Focuses on defense and industrial sectors.'),
('Carbanak', 'Ukraine', 'Cybercriminal group targeting financial institutions.'),
('Sandworm', 'Russia', 'Known for destructive attacks on power grids.'),
('Fin7', 'Unknown', 'Financially motivated group targeting retail.'),
('DarkSide', 'Eastern Europe', 'Ransomware-as-a-Service (RaaS) group.');

-- 3. Malwares
INSERT INTO malwares (malware_name, type, first_seen_date) VALUES
('WannaCry', 'Ransomware', '2017-05-12'),
('Emotet', 'Trojan', '2014-06-01'),
('Cobalt Strike', 'Command & Control', '2012-01-01'),
('Stuxnet', 'Worm', '2010-06-17'),
('Mimikatz', 'Credential Stealer', '2011-04-18'),
('Ryuk', 'Ransomware', '2018-08-01'),
('Pegasus', 'Spyware', '2016-08-25'),
('TrickBot', 'Trojan', '2016-10-01'),
('NotPetya', 'Wiper', '2017-06-27'),
('Zeus', 'Banking Trojan', '2007-07-01');

-- 4. Indicators
INSERT INTO indicators (ioc_value, ioc_type, created_at) VALUES
('192.168.1.105', 'IP', GETDATE()),
('10.0.0.55', 'IP', GETDATE()),
('malware-site.com', 'Domain', GETDATE()),
('phishing-login.net', 'Domain', GETDATE()),
('44d88612fea8a8f36de82e1278abb02f', 'Hash (MD5)', '2023-01-15'),
('5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8', 'Hash (SHA256)', GETDATE()),
('update-windows-sys.exe', 'File Name', GETDATE()),
('cmd.exe', 'File Name', GETDATE()),
('172.16.0.1', 'IP', GETDATE()),
('admin@fake-support.com', 'Email', GETDATE()),
('evil-payload.dll', 'File Name', GETDATE()),
('C:\Windows\System32\evil.exe', 'File Path', GETDATE());

-- 5. Incidents
INSERT INTO incidents (title, description, severity, incident_date) VALUES
('WannaCry Outbreak', 'Global ransomware attack affecting HR servers.', 'High', '2023-10-01'),
('Phishing Campaign Q4', 'Email phishing targeting executive accounts.', 'Medium', '2023-11-15'),
('Database Leak', 'Unathorized access to user DB via SQL Injection.', 'High', '2023-12-05'),
('DDoS Attack on Web', 'Main website unavailable due to traffic flood.', 'Medium', '2023-12-10'),
('Suspicious Login', 'Multiple failed login attempts from unknown IP.', 'Low', '2023-12-12'),
('Malware on CEO Laptop', 'Trojan detected during routine scan.', 'High', '2023-12-20'),
('VPN Brute Force', 'Attempts to guess VPN passwords.', 'Medium', '2024-01-05'),
('Insider Threat', 'Employee downloading sensitive files to USB.', 'High', '2024-01-10'),
('Zero-Day Exploit', 'New vulnerability found in web server.', 'High', '2024-01-15'),
('Policy Violation', 'User installed unauthorized software.', 'Low', '2024-01-20');

-- 6. Reports
INSERT INTO reports (analyst_id, incident_id, title, content) VALUES
(1, 1, 'Analysis of WannaCry', 'Detailed analysis of the ransomware spread...'),
(2, 2, 'Phishing Email Investigation', ' traced origin to IP 192.168...'),
(1, 3, 'SQL Injection Root Cause', 'Input validation was missing...'),
(3, 4, 'DDoS Mitigation Report', 'Traffic blocked via firewall...'),
(4, 5, 'Login Anomaly Review', 'User reset password, issue resolved.'),
(5, 6, 'CEO Laptop Cleanup', 'Re-imaged the machine.'),
(6, 7, 'VPN Logs Audit', 'Blocked range of IPs.'),
(1, 8, 'Data Exfiltration Report', 'Legal team notified.'),
(2, 9, 'Apache Patch Applied', 'Server updated to latest version.'),
(3, 10, 'Software Audit', 'Removed unauthorized tools.');

-- 7. Bridge Tables Data
INSERT INTO incident_indicators (incident_id, indicator_id) VALUES
(1, 5), (1, 3), (2, 4), (2, 10), (3, 2), (6, 7), (6, 11), (7, 1), (7, 9), (8, 12);

INSERT INTO incident_attributions (incident_id, actor_id) VALUES
(1, 3), (2, 1), (3, 9), (4, 2), (6, 7);

INSERT INTO actor_malwares (actor_id, malware_id) VALUES
(1, 3), (3, 1), (2, 9), (8, 9), (7, 10);
GO