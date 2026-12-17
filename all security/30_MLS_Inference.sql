/* ============================================================
   MEMBER 3 - MULTILEVEL SECURITY (MLS) + INFERENCE CONTROL
   Database: SecureSRMS | SQL Server 2016 SP1+ (T-SQL)

   Run order:  01_SRMS_Schema.sql  ->  02_SRMS_Encryption_RBAC.sql  ->  THIS FILE
   Uses the SQL roles created by Member 2: Admin, Instructor, TA, Student, Guest.

   Levels: 1 = Unclassified, 2 = Confidential, 3 = Secret, 4 = Top Secret

   Bell-LaPadula rules implemented here
     - No Read Up   : fn_CanRead  (user clearance >= object classification)
     - No Write Down: fn_CanWrite (user clearance <= object classification)
       Note: a Top Secret user (Admin, level 4) therefore cannot write
       Secret grades/attendance through these procedures.  This is the
       intended "No Write Down" demo.  Admin edits grades via Member 2's
       usp_UpsertGrade (RBAC module).
     - Own published grades / own attendance are released to the owning
       student (controlled declassification of the owner's own record).

   Inference control: minimum query-set size = 3 distinct students.
   ============================================================ */
SET ANSI_NULLS ON;
SET QUOTED_IDENTIFIER ON;
GO
USE SecureSRMS;
GO
SET NOCOUNT ON;
GO

/* Roles come from Member 2; create only if missing so this file never fails */
IF DATABASE_PRINCIPAL_ID(N'Admin')      IS NULL CREATE ROLE [Admin];
IF DATABASE_PRINCIPAL_ID(N'Instructor') IS NULL CREATE ROLE [Instructor];
IF DATABASE_PRINCIPAL_ID(N'TA')         IS NULL CREATE ROLE [TA];
IF DATABASE_PRINCIPAL_ID(N'Student')    IS NULL CREATE ROLE [Student];
IF DATABASE_PRINCIPAL_ID(N'Guest')      IS NULL CREATE ROLE [Guest];
GO

/* ---------- 1) Classification levels and audit trail ---------- */
IF OBJECT_ID(N'dbo.ClassificationLevel', N'U') IS NULL
BEGIN
    CREATE TABLE dbo.ClassificationLevel (
        Classification INT          NOT NULL PRIMARY KEY,
        LevelName      NVARCHAR(30) NOT NULL UNIQUE
    );
END;
GO

MERGE dbo.ClassificationLevel AS t
USING (VALUES (1, N'Unclassified'), (2, N'Confidential'),
              (3, N'Secret'),       (4, N'Top Secret')) AS s (Classification, LevelName)
ON t.Classification = s.Classification
WHEN MATCHED THEN UPDATE SET LevelName = s.LevelName
WHEN NOT MATCHED THEN INSERT (Classification, LevelName) VALUES (s.Classification, s.LevelName);
GO

/* If an AccessAudit table with a different layout already exists (older script version),
   keep it under a new name and create the correct one. */
IF OBJECT_ID(N'dbo.AccessAudit', N'U') IS NOT NULL
   AND (   COL_LENGTH(N'dbo.AccessAudit', N'AuditID')    IS NULL
        OR COL_LENGTH(N'dbo.AccessAudit', N'UserID')     IS NULL
        OR COL_LENGTH(N'dbo.AccessAudit', N'ActionName') IS NULL
        OR COL_LENGTH(N'dbo.AccessAudit', N'ObjectName') IS NULL
        OR COL_LENGTH(N'dbo.AccessAudit', N'Details')    IS NULL
        OR COL_LENGTH(N'dbo.AccessAudit', N'WasAllowed') IS NULL
        OR COL_LENGTH(N'dbo.AccessAudit', N'AuditTime')  IS NULL)
BEGIN
    DECLARE @OldName SYSNAME = N'AccessAudit_Old_' + FORMAT(SYSDATETIME(), N'yyyyMMddHHmmss');
    EXEC sp_rename N'dbo.AccessAudit', @OldName;
END;
GO

IF OBJECT_ID(N'dbo.AccessAudit', N'U') IS NULL
BEGIN
    CREATE TABLE dbo.AccessAudit (
        AuditID    BIGINT IDENTITY(1,1) NOT NULL PRIMARY KEY,
        UserID     INT            NULL,
        ActionName NVARCHAR(100)  NOT NULL,
        ObjectName NVARCHAR(128)  NULL,
        Details    NVARCHAR(1000) NULL,
        WasAllowed BIT            NOT NULL,
        AuditTime  DATETIME2      NOT NULL CONSTRAINT DF_AccessAudit_Time DEFAULT SYSDATETIME()
    );
END;
GO

/* ---------- 2) Bell-LaPadula functions ---------- */
CREATE OR ALTER FUNCTION dbo.fn_CanRead
    (@UserClearance INT, @ObjectClassification INT)
RETURNS BIT
AS
BEGIN
    RETURN CASE WHEN @UserClearance >= @ObjectClassification THEN 1 ELSE 0 END;   -- No Read Up
END;
GO

CREATE OR ALTER FUNCTION dbo.fn_CanWrite
    (@UserClearance INT, @ObjectClassification INT)
RETURNS BIT
AS
BEGIN
    RETURN CASE WHEN @UserClearance <= @ObjectClassification THEN 1 ELSE 0 END;   -- No Write Down
END;
GO

CREATE OR ALTER FUNCTION dbo.fn_IsAssigned
    (@UserID INT, @CourseID INT)
RETURNS BIT
AS
BEGIN
    DECLARE @r BIT = 0;
    IF EXISTS (SELECT 1 FROM dbo.CourseAssignment WHERE UserID = @UserID AND CourseID = @CourseID)
        SET @r = 1;
    RETURN @r;
END;
GO

/* ---------- 3) Common helper procedures ---------- */
CREATE OR ALTER PROCEDURE dbo.usp_Audit_Log
    @UserID INT = NULL, @ActionName NVARCHAR(100), @ObjectName NVARCHAR(128) = NULL,
    @Details NVARCHAR(1000) = NULL, @WasAllowed BIT
AS
BEGIN
    SET NOCOUNT ON;
    INSERT dbo.AccessAudit (UserID, ActionName, ObjectName, Details, WasAllowed)
    VALUES (@UserID, @ActionName, @ObjectName, @Details, @WasAllowed);
END;
GO

CREATE OR ALTER PROCEDURE dbo.usp_MLS_Deny
    @UserID INT, @ActionName NVARCHAR(100), @ObjectName NVARCHAR(128), @Reason NVARCHAR(1000)
AS
BEGIN
    SET NOCOUNT ON;
    EXEC dbo.usp_Audit_Log @UserID, @ActionName, @ObjectName, @Reason, 0;
    THROW 51001, @Reason, 1;
END;
GO

CREATE OR ALTER PROCEDURE dbo.usp_MLS_GetContext
    @UserID INT, @Role NVARCHAR(20) OUTPUT, @Clearance INT OUTPUT
AS
BEGIN
    SET NOCOUNT ON;
    SELECT @Role = [Role], @Clearance = ClearanceLevel FROM dbo.Users WHERE UserID = @UserID;
    IF @Role IS NULL
        THROW 51002, 'Invalid UserID.', 1;
END;
GO

/* Open / close the AES key only when this procedure had to open it.
   Key state is per session, so a key already opened by the caller is left alone. */
CREATE OR ALTER PROCEDURE dbo.usp_MLS_OpenKey
    @OpenedHere BIT OUTPUT
AS
BEGIN
    SET NOCOUNT ON;
    SET @OpenedHere = 0;
    IF NOT EXISTS (SELECT 1 FROM sys.openkeys WHERE key_name = N'SRMS_AES_Key' AND database_id = DB_ID())
    BEGIN
        OPEN SYMMETRIC KEY SRMS_AES_Key DECRYPTION BY CERTIFICATE SRMS_EncryptionCert;
        SET @OpenedHere = 1;
    END;
END;
GO

CREATE OR ALTER PROCEDURE dbo.usp_MLS_CloseKey
    @OpenedHere BIT
AS
BEGIN
    SET NOCOUNT ON;
    IF @OpenedHere = 1
        CLOSE SYMMETRIC KEY SRMS_AES_Key;
END;
GO

/* ---------- 4) Classification-based views (No Read Up at object level) ---------- */
CREATE OR ALTER VIEW dbo.vw_L1_Unclassified_Courses
AS
SELECT CourseID, CourseName, [Description], PublicInfo
FROM dbo.Course
WHERE Classification = 1;
GO

CREATE OR ALTER VIEW dbo.vw_L2_Confidential_Students
AS
SELECT StudentID, FullName, Email, Department, ClearanceLevel
FROM dbo.Student
WHERE ClearanceLevel <= 2;
GO

CREATE OR ALTER VIEW dbo.vw_L2_Confidential_Instructors
AS
SELECT InstructorID, FullName, Email, ClearanceLevel
FROM dbo.Instructor
WHERE ClearanceLevel <= 3;
GO

CREATE OR ALTER VIEW dbo.vw_L3_Secret_Attendance
AS
SELECT AttendanceID, StudentID, CourseID, [Status], DateRecorded, Classification
FROM dbo.Attendance
WHERE Classification = 3;
GO

CREATE OR ALTER VIEW dbo.vw_L3_Secret_GradesMeta
AS
SELECT GradeID, StudentID, CourseID, DateEntered, IsPublished, Classification
FROM dbo.Grades
WHERE Classification = 3;
GO

/* Restricted view for TA: no DOB, phone, e-mail or encrypted student number */
CREATE OR ALTER VIEW dbo.vw_TA_StudentDirectory
AS
SELECT s.StudentID, s.FullName, s.Department, e.CourseID, c.CourseName
FROM dbo.Student s
JOIN dbo.Enrollment e ON e.StudentID = s.StudentID
JOIN dbo.Course c     ON c.CourseID  = e.CourseID;
GO

/* Restricted view for Student/TA: aggregate only, groups of >= 3 distinct students */
CREATE OR ALTER VIEW dbo.vw_Student_CourseStats
AS
SELECT a.CourseID, c.CourseName,
       COUNT(DISTINCT a.StudentID) AS StudentsCounted,
       COUNT(*)                    AS AttendanceRecords,
       SUM(CASE WHEN a.[Status] = 1 THEN 1 ELSE 0 END) AS PresentRecords,
       CAST(100.0 * SUM(CASE WHEN a.[Status] = 1 THEN 1 ELSE 0 END) / NULLIF(COUNT(*), 0) AS DECIMAL(5,2)) AS AttendancePercent
FROM dbo.Attendance a
JOIN dbo.Course c ON c.CourseID = a.CourseID
GROUP BY a.CourseID, c.CourseName
HAVING COUNT(DISTINCT a.StudentID) >= 3;
GO

/* ---------- 5) Course lists and rosters ---------- */
CREATE OR ALTER PROCEDURE dbo.usp_Course_GetAssigned
    @UserID INT
AS
BEGIN
    SET NOCOUNT ON;
    DECLARE @Role NVARCHAR(20), @Clearance INT;
    EXEC dbo.usp_MLS_GetContext @UserID, @Role OUTPUT, @Clearance OUTPUT;
    IF @Role NOT IN (N'Admin', N'Instructor', N'TA')
        EXEC dbo.usp_MLS_Deny @UserID, N'COURSE_LIST', N'CourseAssignment', N'Role is not allowed.';

    SELECT c.CourseID, c.CourseName
    FROM dbo.Course c
    WHERE @Role = N'Admin'
       OR EXISTS (SELECT 1 FROM dbo.CourseAssignment ca WHERE ca.UserID = @UserID AND ca.CourseID = c.CourseID)
    ORDER BY c.CourseID;
END;
GO

CREATE OR ALTER PROCEDURE dbo.usp_Course_GetRoster
    @UserID INT, @CourseID INT
AS
BEGIN
    SET NOCOUNT ON;
    DECLARE @Role NVARCHAR(20), @Clearance INT;
    EXEC dbo.usp_MLS_GetContext @UserID, @Role OUTPUT, @Clearance OUTPUT;
    IF @Role NOT IN (N'Admin', N'Instructor', N'TA')
        EXEC dbo.usp_MLS_Deny @UserID, N'ROSTER_READ', N'Enrollment', N'Role is not allowed.';
    IF @Role <> N'Admin' AND dbo.fn_IsAssigned(@UserID, @CourseID) = 0
        EXEC dbo.usp_MLS_Deny @UserID, N'ROSTER_READ', N'Enrollment', N'User is not assigned to this course.';
    IF dbo.fn_CanRead(@Clearance, 2) = 0
        EXEC dbo.usp_MLS_Deny @UserID, N'ROSTER_READ', N'Student', N'No Read Up: Confidential clearance required.';

    SELECT s.StudentID, s.FullName, s.Department
    FROM dbo.Enrollment e
    JOIN dbo.Student s ON s.StudentID = e.StudentID
    WHERE e.CourseID = @CourseID
      AND dbo.fn_CanRead(@Clearance, s.ClearanceLevel) = 1
    ORDER BY s.FullName;

    EXEC dbo.usp_Audit_Log @UserID, N'ROSTER_READ', N'Enrollment', N'Roster returned.', 1;
END;
GO

CREATE OR ALTER PROCEDURE dbo.usp_TA_GetStudents
    @UserID INT, @CourseID INT
AS
BEGIN
    SET NOCOUNT ON;
    DECLARE @Role NVARCHAR(20), @Clearance INT;
    EXEC dbo.usp_MLS_GetContext @UserID, @Role OUTPUT, @Clearance OUTPUT;
    IF @Role <> N'TA'
        EXEC dbo.usp_MLS_Deny @UserID, N'TA_STUDENT_READ', N'Student', N'TA role required.';
    IF dbo.fn_IsAssigned(@UserID, @CourseID) = 0
        EXEC dbo.usp_MLS_Deny @UserID, N'TA_STUDENT_READ', N'Student', N'TA is not assigned to this course.';
    IF dbo.fn_CanRead(@Clearance, 2) = 0
        EXEC dbo.usp_MLS_Deny @UserID, N'TA_STUDENT_READ', N'Student', N'No Read Up: Confidential clearance required.';

    SELECT StudentID, FullName, Department, CourseID, CourseName
    FROM dbo.vw_TA_StudentDirectory
    WHERE CourseID = @CourseID
    ORDER BY FullName;

    EXEC dbo.usp_Audit_Log @UserID, N'TA_STUDENT_READ', N'Student', N'Restricted student directory returned.', 1;
END;
GO

/* ---------- 6) Grades (Secret, AES encrypted) ---------- */
CREATE OR ALTER PROCEDURE dbo.usp_Instructor_GetGrades
    @UserID INT, @CourseID INT
AS
BEGIN
    SET NOCOUNT ON;
    DECLARE @Role NVARCHAR(20), @Clearance INT, @OpenedHere BIT;
    EXEC dbo.usp_MLS_GetContext @UserID, @Role OUTPUT, @Clearance OUTPUT;
    IF @Role NOT IN (N'Admin', N'Instructor')
        EXEC dbo.usp_MLS_Deny @UserID, N'GRADE_READ', N'Grades', N'Only Admin/Instructor may read grades.';
    IF @Role <> N'Admin' AND dbo.fn_IsAssigned(@UserID, @CourseID) = 0
        EXEC dbo.usp_MLS_Deny @UserID, N'GRADE_READ', N'Grades', N'Instructor is not assigned to this course.';
    IF dbo.fn_CanRead(@Clearance, 3) = 0
        EXEC dbo.usp_MLS_Deny @UserID, N'GRADE_READ', N'Grades', N'No Read Up: Secret clearance required.';

    EXEC dbo.usp_MLS_OpenKey @OpenedHere OUTPUT;

    SELECT g.GradeID, g.StudentID, s.FullName, g.CourseID,
           CONVERT(DECIMAL(5,2), DecryptByKey(g.GradeValueEnc)) AS GradeValue,
           g.DateEntered, g.IsPublished
    FROM dbo.Grades g
    JOIN dbo.Student s ON s.StudentID = g.StudentID
    WHERE g.CourseID = @CourseID
    ORDER BY s.FullName;

    EXEC dbo.usp_MLS_CloseKey @OpenedHere;
    EXEC dbo.usp_Audit_Log @UserID, N'GRADE_READ', N'Grades', N'Grades decrypted for authorized user.', 1;
END;
GO

CREATE OR ALTER PROCEDURE dbo.usp_Instructor_SaveGrade
    @UserID INT, @StudentID INT, @CourseID INT, @Grade DECIMAL(5,2)
AS
BEGIN
    SET NOCOUNT ON;
    DECLARE @Role NVARCHAR(20), @Clearance INT, @OpenedHere BIT, @Enc VARBINARY(256);
    EXEC dbo.usp_MLS_GetContext @UserID, @Role OUTPUT, @Clearance OUTPUT;
    IF @Role NOT IN (N'Admin', N'Instructor')
        EXEC dbo.usp_MLS_Deny @UserID, N'GRADE_WRITE', N'Grades', N'Only Admin/Instructor may save grades.';
    IF @Role <> N'Admin' AND dbo.fn_IsAssigned(@UserID, @CourseID) = 0
        EXEC dbo.usp_MLS_Deny @UserID, N'GRADE_WRITE', N'Grades', N'Instructor is not assigned to this course.';
    IF dbo.fn_CanWrite(@Clearance, 3) = 0
        EXEC dbo.usp_MLS_Deny @UserID, N'GRADE_WRITE', N'Grades', N'No Write Down: clearance is higher than the Secret classification of Grades.';
    IF @Grade IS NULL OR @Grade < 0 OR @Grade > 100
        THROW 51004, 'Grade must be between 0 and 100.', 1;
    IF NOT EXISTS (SELECT 1 FROM dbo.Enrollment WHERE StudentID = @StudentID AND CourseID = @CourseID)
        THROW 51005, 'Student is not enrolled in this course.', 1;

    EXEC dbo.usp_MLS_OpenKey @OpenedHere OUTPUT;
    SET @Enc = EncryptByKey(KEY_GUID(N'SRMS_AES_Key'), CONVERT(VARBINARY(16), @Grade));
    EXEC dbo.usp_MLS_CloseKey @OpenedHere;

    IF EXISTS (SELECT 1 FROM dbo.Grades WHERE StudentID = @StudentID AND CourseID = @CourseID)
        UPDATE dbo.Grades
        SET GradeValueEnc = @Enc, DateEntered = GETDATE()
        WHERE StudentID = @StudentID AND CourseID = @CourseID;
    ELSE
        INSERT dbo.Grades (StudentID, CourseID, GradeValueEnc, Classification)
        VALUES (@StudentID, @CourseID, @Enc, 3);

    EXEC dbo.usp_Audit_Log @UserID, N'GRADE_WRITE', N'Grades', N'Encrypted grade saved.', 1;
END;
GO

CREATE OR ALTER PROCEDURE dbo.usp_Instructor_PublishGrade
    @UserID INT, @GradeID INT, @Publish BIT = 1
AS
BEGIN
    SET NOCOUNT ON;
    DECLARE @Role NVARCHAR(20), @Clearance INT, @CourseID INT;
    EXEC dbo.usp_MLS_GetContext @UserID, @Role OUTPUT, @Clearance OUTPUT;
    SELECT @CourseID = CourseID FROM dbo.Grades WHERE GradeID = @GradeID;
    IF @CourseID IS NULL
        THROW 51007, 'Grade not found.', 1;
    IF @Role NOT IN (N'Admin', N'Instructor')
        EXEC dbo.usp_MLS_Deny @UserID, N'GRADE_PUBLISH', N'Grades', N'Only Admin/Instructor may publish grades.';
    IF @Role <> N'Admin' AND dbo.fn_IsAssigned(@UserID, @CourseID) = 0
        EXEC dbo.usp_MLS_Deny @UserID, N'GRADE_PUBLISH', N'Grades', N'Instructor is not assigned to this course.';
    IF dbo.fn_CanWrite(@Clearance, 3) = 0
        EXEC dbo.usp_MLS_Deny @UserID, N'GRADE_PUBLISH', N'Grades', N'No Write Down: clearance is higher than the Secret classification of Grades.';

    UPDATE dbo.Grades SET IsPublished = @Publish WHERE GradeID = @GradeID;
    EXEC dbo.usp_Audit_Log @UserID, N'GRADE_PUBLISH', N'Grades', N'Grade publish flag changed.', 1;
END;
GO

CREATE OR ALTER PROCEDURE dbo.usp_Student_GetPublishedGrades
    @UserID INT
AS
BEGIN
    SET NOCOUNT ON;
    DECLARE @Role NVARCHAR(20), @Clearance INT, @StudentID INT, @OpenedHere BIT;
    EXEC dbo.usp_MLS_GetContext @UserID, @Role OUTPUT, @Clearance OUTPUT;
    IF @Role <> N'Student'
        EXEC dbo.usp_MLS_Deny @UserID, N'STUDENT_GRADE_READ', N'Grades', N'Student role required.';
    SELECT @StudentID = StudentID FROM dbo.Student WHERE UserID = @UserID;
    IF @StudentID IS NULL
        THROW 51008, 'No student profile is linked to this user.', 1;

    EXEC dbo.usp_MLS_OpenKey @OpenedHere OUTPUT;

    SELECT g.GradeID, g.CourseID, c.CourseName,
           CONVERT(DECIMAL(5,2), DecryptByKey(g.GradeValueEnc)) AS GradeValue,
           g.DateEntered
    FROM dbo.Grades g
    JOIN dbo.Course c ON c.CourseID = g.CourseID
    WHERE g.StudentID = @StudentID AND g.IsPublished = 1
    ORDER BY c.CourseName;

    EXEC dbo.usp_MLS_CloseKey @OpenedHere;
    EXEC dbo.usp_Audit_Log @UserID, N'STUDENT_GRADE_READ', N'Grades', N'Own published grades returned.', 1;
END;
GO

/* ---------- 7) Attendance (Secret) ---------- */
CREATE OR ALTER PROCEDURE dbo.usp_Attendance_Record
    @UserID INT, @StudentID INT, @CourseID INT, @Status BIT
AS
BEGIN
    SET NOCOUNT ON;
    DECLARE @Role NVARCHAR(20), @Clearance INT;
    EXEC dbo.usp_MLS_GetContext @UserID, @Role OUTPUT, @Clearance OUTPUT;
    IF @Role NOT IN (N'Admin', N'Instructor', N'TA')
        EXEC dbo.usp_MLS_Deny @UserID, N'ATTENDANCE_WRITE', N'Attendance', N'Role is not allowed.';
    IF @Role <> N'Admin' AND dbo.fn_IsAssigned(@UserID, @CourseID) = 0
        EXEC dbo.usp_MLS_Deny @UserID, N'ATTENDANCE_WRITE', N'Attendance', N'User is not assigned to this course.';
    IF dbo.fn_CanWrite(@Clearance, 3) = 0
        EXEC dbo.usp_MLS_Deny @UserID, N'ATTENDANCE_WRITE', N'Attendance', N'No Write Down: clearance is higher than the Secret classification of Attendance.';
    IF NOT EXISTS (SELECT 1 FROM dbo.Enrollment WHERE StudentID = @StudentID AND CourseID = @CourseID)
        THROW 51010, 'Student is not enrolled in this course.', 1;

    INSERT dbo.Attendance (StudentID, CourseID, [Status], Classification)
    VALUES (@StudentID, @CourseID, @Status, 3);

    EXEC dbo.usp_Audit_Log @UserID, N'ATTENDANCE_WRITE', N'Attendance', N'Attendance recorded.', 1;
END;
GO

CREATE OR ALTER PROCEDURE dbo.usp_Attendance_Get
    @UserID INT, @CourseID INT = NULL
AS
BEGIN
    SET NOCOUNT ON;
    DECLARE @Role NVARCHAR(20), @Clearance INT, @StudentID INT;
    EXEC dbo.usp_MLS_GetContext @UserID, @Role OUTPUT, @Clearance OUTPUT;

    IF @Role = N'Student'
    BEGIN
        SELECT @StudentID = StudentID FROM dbo.Student WHERE UserID = @UserID;
        IF @StudentID IS NULL
            THROW 51013, 'No student profile is linked to this user.', 1;
        SELECT a.AttendanceID, a.CourseID, c.CourseName, a.[Status], a.DateRecorded
        FROM dbo.Attendance a
        JOIN dbo.Course c ON c.CourseID = a.CourseID
        WHERE a.StudentID = @StudentID AND (@CourseID IS NULL OR a.CourseID = @CourseID)
        ORDER BY a.DateRecorded DESC;
    END
    ELSE
    BEGIN
        IF @Role NOT IN (N'Admin', N'Instructor', N'TA')
            EXEC dbo.usp_MLS_Deny @UserID, N'ATTENDANCE_READ', N'Attendance', N'Role is not allowed.';
        IF @CourseID IS NULL
            THROW 51011, 'Staff must specify CourseID.', 1;
        IF @Role <> N'Admin' AND dbo.fn_IsAssigned(@UserID, @CourseID) = 0
            EXEC dbo.usp_MLS_Deny @UserID, N'ATTENDANCE_READ', N'Attendance', N'User is not assigned to this course.';
        IF dbo.fn_CanRead(@Clearance, 3) = 0
            EXEC dbo.usp_MLS_Deny @UserID, N'ATTENDANCE_READ', N'Attendance', N'No Read Up: Secret clearance required.';

        SELECT a.AttendanceID, a.StudentID, s.FullName, a.CourseID, a.[Status], a.DateRecorded
        FROM dbo.Attendance a
        JOIN dbo.Student s ON s.StudentID = a.StudentID
        WHERE a.CourseID = @CourseID
        ORDER BY a.DateRecorded DESC;
    END;

    EXEC dbo.usp_Audit_Log @UserID, N'ATTENDANCE_READ', N'Attendance', N'Attendance returned.', 1;
END;
GO

/* ---------- 8) Inference control: minimum 3 DISTINCT students ---------- */
CREATE OR ALTER PROCEDURE dbo.usp_Stats_CourseGrades
    @UserID INT, @CourseID INT
AS
BEGIN
    SET NOCOUNT ON;
    DECLARE @Role NVARCHAR(20), @Clearance INT, @N INT, @OpenedHere BIT;
    EXEC dbo.usp_MLS_GetContext @UserID, @Role OUTPUT, @Clearance OUTPUT;
    IF @Role NOT IN (N'Admin', N'Instructor')
        EXEC dbo.usp_MLS_Deny @UserID, N'INFERENCE_QUERY', N'Grades', N'Only Admin/Instructor may request grade statistics.';
    IF @Role <> N'Admin' AND dbo.fn_IsAssigned(@UserID, @CourseID) = 0
        EXEC dbo.usp_MLS_Deny @UserID, N'INFERENCE_QUERY', N'Grades', N'User is not assigned to this course.';
    IF dbo.fn_CanRead(@Clearance, 3) = 0
        EXEC dbo.usp_MLS_Deny @UserID, N'INFERENCE_QUERY', N'Grades', N'No Read Up: Secret clearance required.';

    SELECT @N = COUNT(DISTINCT StudentID) FROM dbo.Grades WHERE CourseID = @CourseID;
    IF @N < 3
        EXEC dbo.usp_MLS_Deny @UserID, N'INFERENCE_BLOCKED', N'Grades',
             N'Inference blocked: an aggregate needs at least 3 distinct students.';

    EXEC dbo.usp_MLS_OpenKey @OpenedHere OUTPUT;

    SELECT CourseID,
           COUNT(DISTINCT StudentID) AS StudentsCounted,
           CAST(AVG(CONVERT(DECIMAL(5,2), DecryptByKey(GradeValueEnc))) AS DECIMAL(5,2)) AS AverageGrade,
           MIN(CONVERT(DECIMAL(5,2), DecryptByKey(GradeValueEnc))) AS MinGrade,
           MAX(CONVERT(DECIMAL(5,2), DecryptByKey(GradeValueEnc))) AS MaxGrade
    FROM dbo.Grades
    WHERE CourseID = @CourseID
    GROUP BY CourseID;

    EXEC dbo.usp_MLS_CloseKey @OpenedHere;
    EXEC dbo.usp_Audit_Log @UserID, N'INFERENCE_QUERY', N'Grades', N'Aggregate released for group size >= 3.', 1;
END;
GO

CREATE OR ALTER PROCEDURE dbo.usp_Student_CourseStats
    @UserID INT
AS
BEGIN
    SET NOCOUNT ON;
    DECLARE @Role NVARCHAR(20), @Clearance INT;
    EXEC dbo.usp_MLS_GetContext @UserID, @Role OUTPUT, @Clearance OUTPUT;
    IF @Role NOT IN (N'Student', N'TA')
        EXEC dbo.usp_MLS_Deny @UserID, N'STUDENT_STATS', N'Attendance', N'Student or TA role required.';

    IF @Role = N'Student'
        SELECT v.*
        FROM dbo.vw_Student_CourseStats v
        WHERE v.CourseID IN (SELECT e.CourseID
                             FROM dbo.Enrollment e
                             JOIN dbo.Student s ON s.StudentID = e.StudentID
                             WHERE s.UserID = @UserID);
    ELSE
        SELECT v.*
        FROM dbo.vw_Student_CourseStats v
        WHERE v.CourseID IN (SELECT ca.CourseID FROM dbo.CourseAssignment ca WHERE ca.UserID = @UserID);

    EXEC dbo.usp_Audit_Log @UserID, N'STUDENT_STATS', N'Attendance', N'K-safe statistics returned.', 1;
END;
GO

/* ---------- 9) Permissions (procedures are the controlled interface) ---------- */
GRANT EXECUTE ON dbo.usp_Course_GetAssigned        TO [Admin], [Instructor], [TA];
GRANT EXECUTE ON dbo.usp_Course_GetRoster          TO [Admin], [Instructor], [TA];
GRANT EXECUTE ON dbo.usp_TA_GetStudents            TO [TA];
GRANT EXECUTE ON dbo.usp_Instructor_GetGrades      TO [Admin], [Instructor];
GRANT EXECUTE ON dbo.usp_Instructor_SaveGrade      TO [Admin], [Instructor];
GRANT EXECUTE ON dbo.usp_Instructor_PublishGrade   TO [Admin], [Instructor];
GRANT EXECUTE ON dbo.usp_Student_GetPublishedGrades TO [Student];
GRANT EXECUTE ON dbo.usp_Attendance_Record         TO [Admin], [Instructor], [TA];
GRANT EXECUTE ON dbo.usp_Attendance_Get            TO [Admin], [Instructor], [TA], [Student];
GRANT EXECUTE ON dbo.usp_Stats_CourseGrades        TO [Admin], [Instructor];
GRANT EXECUTE ON dbo.usp_Student_CourseStats       TO [Student], [TA];

-- Views: each role only gets the views at or below its clearance (No Read Up)
GRANT SELECT ON dbo.vw_L1_Unclassified_Courses   TO [Guest], [Student], [TA], [Instructor], [Admin];
GRANT SELECT ON dbo.vw_L2_Confidential_Students  TO [Instructor], [Admin];
GRANT SELECT ON dbo.vw_L2_Confidential_Instructors TO [Instructor], [Admin];
GRANT SELECT ON dbo.vw_L3_Secret_Attendance      TO [Instructor], [Admin];
GRANT SELECT ON dbo.vw_L3_Secret_GradesMeta      TO [Instructor], [Admin];
GRANT SELECT ON dbo.vw_TA_StudentDirectory       TO [TA];
GRANT SELECT ON dbo.vw_Student_CourseStats       TO [Student], [TA];
GRANT SELECT ON dbo.AccessAudit                  TO [Admin];

DENY SELECT ON dbo.vw_L2_Confidential_Students    TO [Guest], [Student], [TA];
DENY SELECT ON dbo.vw_L2_Confidential_Instructors TO [Guest], [Student], [TA];
DENY SELECT ON dbo.vw_L3_Secret_Attendance        TO [Guest], [Student], [TA];
DENY SELECT ON dbo.vw_L3_Secret_GradesMeta        TO [Guest], [Student], [TA];
DENY SELECT ON dbo.vw_TA_StudentDirectory         TO [Guest], [Student];
DENY SELECT ON dbo.vw_Student_CourseStats         TO [Guest];
DENY SELECT ON dbo.AccessAudit                    TO [Guest], [Student], [TA], [Instructor];
GO

PRINT 'Member 3 MLS + Inference Control installed successfully.';
GO
