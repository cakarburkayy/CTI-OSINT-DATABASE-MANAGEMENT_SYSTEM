/*
   -------------------------------------------------------
   PROJECT: Cyber Threat Intelligence (CTI) Platform
   FILE:    03_Sample_Queries.sql
   TOPIC:   Verification & Scenario-Based Advanced Queries
   -------------------------------------------------------
*/

USE CTI_Platform;
GO

-- =======================================================
-- PART 1: ADVANCED SCENARIO QUERIES
-- =======================================================

-- =======================================================
-- SCENARIO A: Threat Actor Groups and Their Malwares
-- Objective: Join Threat Actors and Malwares tables via M:N relationship.
-- =======================================================
PRINT '>>> SCENARIO A RESULTS: Threat Actors & Malwares <<<';

SELECT 
    TA.actor_name AS Threat_Actor_Group,
    TA.origin_country AS Origin_Country,
    M.malware_name AS Malware_Used,
    M.type AS Malware_Type
FROM threat_actors TA
JOIN actor_malwares AM ON TA.actor_id = AM.actor_id
JOIN malwares M ON AM.malware_id = M.malware_id
ORDER BY TA.actor_name;
GO

-- =======================================================
-- SCENARIO B: Incident Forensics & Digital Evidence (IOCs)
-- Objective: Match Incidents with technical Indicators.
-- Note: Filters only 'High' and 'Medium' severity incidents.
-- =======================================================
PRINT '>>> SCENARIO B RESULTS: Incidents & Digital Evidence <<<';

SELECT 
    Inc.title AS Incident_Title,
    Inc.incident_date AS Incident_Date,
    Ind.ioc_type AS Evidence_Type,
    Ind.ioc_value AS Evidence_Value
FROM incidents Inc
JOIN incident_indicators II ON Inc.incident_id = II.incident_id
JOIN indicators Ind ON II.indicator_id = Ind.indicator_id
WHERE Inc.severity IN ('High', 'Medium');
GO

-- =======================================================
-- SCENARIO C: Analyst Performance Report
-- Objective: Count how many reports each analyst has written (Uses GROUP BY).
-- =======================================================
PRINT '>>> SCENARIO C RESULTS: Analyst Performance <<<';

SELECT 
    A.full_name AS Analyst_Name,
    A.role AS Job_Title,
    COUNT(R.report_id) AS Reports_Written
FROM analysts A
LEFT JOIN reports R ON A.analyst_id = R.analyst_id
GROUP BY A.full_name, A.role
ORDER BY Reports_Written DESC;
GO

-- =======================================================
-- SCENARIO D: Incident Attribution
-- Objective: Identify the suspected groups behind specific incidents.
-- =======================================================
PRINT '>>> SCENARIO D RESULTS: Incident Attribution <<<';

SELECT 
    I.title AS Incident_Title,
    I.severity AS Risk_Level,
    TA.actor_name AS Suspected_Group,
    TA.description AS Group_Description
FROM incidents I
JOIN incident_attributions IA ON I.incident_id = IA.incident_id
JOIN threat_actors TA ON IA.actor_id = TA.actor_id;
GO

-- =======================================================
-- SCENARIO E: Ransomware Analysis
-- Objective: Filter Ransomware types detected after a specific date.
-- =======================================================
PRINT '>>> SCENARIO E RESULTS: Recent Ransomware Analysis <<<';

SELECT 
    malware_name, 
    first_seen_date 
FROM malwares 
WHERE type = 'Ransomware' 
AND first_seen_date > '2015-01-01'
ORDER BY first_seen_date DESC;
GO

-- =======================================================
-- PART 2: GENERAL TABLE CHECKS (FULL DUMP)
-- Objective: Verify all data in all tables.
-- =======================================================

PRINT '------------------------------------------------';
PRINT '>>> PART 2: GENERAL TABLE VERIFICATION <<<';
PRINT '------------------------------------------------';

PRINT '>>> 1. TABLE: ANALYSTS <<<';
SELECT * FROM analysts;

PRINT '>>> 2. TABLE: THREAT ACTORS <<<';
SELECT * FROM threat_actors;

PRINT '>>> 3. TABLE: MALWARES <<<';
SELECT * FROM malwares;

PRINT '>>> 4. TABLE: INDICATORS (IOCs) <<<';
SELECT * FROM indicators;

PRINT '>>> 5. TABLE: INCIDENTS <<<';
SELECT * FROM incidents;

PRINT '>>> 6. TABLE: REPORTS <<<';
SELECT * FROM reports;

PRINT '>>> 7. BRIDGE TABLES (RELATIONSHIPS) <<<';
SELECT * FROM incident_indicators;
SELECT * FROM incident_attributions;
SELECT * FROM actor_malwares;
GO