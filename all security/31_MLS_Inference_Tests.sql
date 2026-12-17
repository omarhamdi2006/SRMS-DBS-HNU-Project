/* ============================================================
   MEMBER 3 - MLS + INFERENCE CONTROL TEST CASES
   Run AFTER 01, 02 and 30_MLS_Inference.sql.
   IDs (from 02 sample data): Admin=1, Instructor=2, TA=3, Student1=4,
   Student2=5, Guest=6.  Course 1: Instructor + TA assigned.
   Run the whole file as dbo; the procedures open the AES key themselves.
   ============================================================ */
SET ANSI_NULLS ON;
SET QUOTED_IDENTIFIER ON;
GO
USE SecureSRMS;
GO
SET NOCOUNT ON;
GO

/* ---------- Prerequisite guard: stop (compile only) if 02 / 30 were not run in THIS database ---------- */
IF KEY_GUID(N'SRMS_AES_Key') IS NULL
   OR NOT EXISTS (SELECT 1 FROM dbo.Users WHERE UserID IN (1, 2, 3, 4, 5, 6) HAVING COUNT(*) = 6)
   OR OBJECT_ID(N'dbo.usp_Instructor_SaveGrade', N'P') IS NULL
BEGIN
    PRINT 'STOP: SRMS_AES_Key and/or the 6 sample users (UserID 1-6) and/or 30_MLS_Inference.sql are missing in database SecureSRMS.';
    PRINT 'Run 01_SRMS_Schema.sql, 02_SRMS_Encryption_RBAC.sql (check it finishes with no errors), then 30_MLS_Inference.sql, then run this file again.';
    SET NOEXEC ON;
END;
GO

/* ---------- Test data (idempotent): a 3rd student so Course 1 has >= 3 students ---------- */
IF NOT EXISTS (SELECT 1 FROM sys.openkeys WHERE key_name = N'SRMS_AES_Key' AND database_id = DB_ID())
    OPEN SYMMETRIC KEY SRMS_AES_Key DECRYPTION BY CERTIFICATE SRMS_EncryptionCert;

DECLARE @KeyGUID UNIQUEIDENTIFIER = KEY_GUID(N'SRMS_AES_Key');
DECLARE @Salt VARBINARY(16) = CRYPT_GEN_RANDOM(16);
DECLARE @U3 INT, @S3 INT;

IF NOT EXISTS (SELECT 1 FROM dbo.Users WHERE UsernameHash = HASHBYTES('SHA2_256', LOWER(N'stu3')))
    INSERT dbo.Users (UsernameHash, UsernameEnc, PasswordSalt, [Password], [Role], ClearanceLevel)
    VALUES (HASHBYTES('SHA2_256', LOWER(N'stu3')),
            EncryptByKey(@KeyGUID, N'stu3'),
            @Salt,
            EncryptByKey(@KeyGUID, HASHBYTES('SHA2_512', @Salt + CAST(N'Stu3@123' AS VARBINARY(100)))),
            N'Student', 2);
SELECT @U3 = UserID FROM dbo.Users WHERE UsernameHash = HASHBYTES('SHA2_256', LOWER(N'stu3'));

IF NOT EXISTS (SELECT 1 FROM dbo.Student WHERE Email = N'lina.samir@univ.edu')
    INSERT dbo.Student (StudentNumberEnc, UserID, FullName, Email, PhoneEnc, DOB, Department, ClearanceLevel)
    VALUES (EncryptByKey(@KeyGUID, N'STU-2026-003'), @U3, N'Lina Samir', N'lina.samir@univ.edu',
            EncryptByKey(@KeyGUID, N'+201007778899'), '2004-02-02', N'Computer Science', 2);
SELECT @S3 = StudentID FROM dbo.Student WHERE Email = N'lina.samir@univ.edu';

IF NOT EXISTS (SELECT 1 FROM dbo.Enrollment WHERE StudentID = @S3 AND CourseID = 1)
    INSERT dbo.Enrollment (StudentID, CourseID) VALUES (@S3, 1);

IF NOT EXISTS (SELECT 1 FROM dbo.Grades WHERE StudentID = @S3 AND CourseID = 1)
    INSERT dbo.Grades (StudentID, CourseID, GradeValueEnc, IsPublished, Classification)
    VALUES (@S3, 1, EncryptByKey(@KeyGUID, CAST(CAST(79.25 AS DECIMAL(5,2)) AS VARBINARY(16))), 0, 3);

IF NOT EXISTS (SELECT 1 FROM dbo.Attendance WHERE StudentID = @S3 AND CourseID = 1)
    INSERT dbo.Attendance (StudentID, CourseID, [Status], Classification) VALUES (@S3, 1, 1, 3);

CLOSE SYMMETRIC KEY SRMS_AES_Key;
GO

/* ---------- Bell-LaPadula function checks ---------- */
-- M01: No Read Up      : (clearance 2, Secret 3) -> 0 ; (3,3) -> 1 ; (4,3) -> 1
SELECT dbo.fn_CanRead(2,3) AS StudentReadsSecret_Expect0, dbo.fn_CanRead(3,3) AS SecretReadsSecret_Expect1, dbo.fn_CanRead(4,3) AS TSReadsSecret_Expect1;
GO
-- M02: No Write Down   : (clearance 4, Secret 3) -> 0 ; (3,3) -> 1 ; (2,3) -> 1
SELECT dbo.fn_CanWrite(4,3) AS TSWritesSecret_Expect0, dbo.fn_CanWrite(3,3) AS SecretWritesSecret_Expect1, dbo.fn_CanWrite(2,3) AS ConfWritesSecret_Expect1;
GO

/* ---------- Grades ---------- */
-- T01: Instructor saves grade (expected SUCCESS)
EXEC dbo.usp_Instructor_SaveGrade @UserID=2, @StudentID=1, @CourseID=1, @Grade=88.50;
GO
-- T02: Instructor reads grades (expected SUCCESS, decrypted values, student 1 = 88.50)
EXEC dbo.usp_Instructor_GetGrades @UserID=2, @CourseID=1;
GO
-- T03: TA tries to read grades (expected BLOCK)
BEGIN TRY EXEC dbo.usp_Instructor_GetGrades @UserID=3, @CourseID=1; END TRY
BEGIN CATCH PRINT CONCAT('T03 expected block: ', ERROR_MESSAGE()); END CATCH;
GO
-- T04: Student tries to read grades (expected BLOCK)
BEGIN TRY EXEC dbo.usp_Instructor_GetGrades @UserID=4, @CourseID=1; END TRY
BEGIN CATCH PRINT CONCAT('T04 expected block: ', ERROR_MESSAGE()); END CATCH;
GO
-- T05: Invalid grade range (expected BLOCK)
BEGIN TRY EXEC dbo.usp_Instructor_SaveGrade @UserID=2, @StudentID=1, @CourseID=1, @Grade=150; END TRY
BEGIN CATCH PRINT CONCAT('T05 expected block: ', ERROR_MESSAGE()); END CATCH;
GO
-- T06: Student not enrolled in the course (expected BLOCK)
BEGIN TRY EXEC dbo.usp_Instructor_SaveGrade @UserID=2, @StudentID=999, @CourseID=1, @Grade=75; END TRY
BEGIN CATCH PRINT CONCAT('T06 expected block: ', ERROR_MESSAGE()); END CATCH;
GO
-- T06b: Instructor saves a grade in a course he is not assigned to (expected BLOCK)
BEGIN TRY EXEC dbo.usp_Instructor_SaveGrade @UserID=2, @StudentID=1, @CourseID=2, @Grade=75; END TRY
BEGIN CATCH PRINT CONCAT('T06b expected block: ', ERROR_MESSAGE()); END CATCH;
GO
-- T07: Student sees only own published grades (expected: student 1 published grade only)
EXEC dbo.usp_Student_GetPublishedGrades @UserID=4;
GO
-- T07b: Instructor publishes a grade (expected SUCCESS)
DECLARE @G INT = (SELECT TOP (1) GradeID FROM dbo.Grades WHERE StudentID = 2 AND CourseID = 1);
EXEC dbo.usp_Instructor_PublishGrade @UserID=2, @GradeID=@G, @Publish=1;
GO

/* ---------- No Write Down ---------- */
-- W01: Admin (Top Secret) writes Secret grade (expected BLOCK - No Write Down)
BEGIN TRY EXEC dbo.usp_Instructor_SaveGrade @UserID=1, @StudentID=1, @CourseID=1, @Grade=90; END TRY
BEGIN CATCH PRINT CONCAT('W01 expected block: ', ERROR_MESSAGE()); END CATCH;
GO
-- W02: Admin (Top Secret) records Secret attendance (expected BLOCK - No Write Down)
BEGIN TRY EXEC dbo.usp_Attendance_Record @UserID=1, @StudentID=1, @CourseID=1, @Status=1; END TRY
BEGIN CATCH PRINT CONCAT('W02 expected block: ', ERROR_MESSAGE()); END CATCH;
GO

/* ---------- Attendance ---------- */
-- T08: Student records own attendance (expected BLOCK)
BEGIN TRY EXEC dbo.usp_Attendance_Record @UserID=4, @StudentID=1, @CourseID=1, @Status=1; END TRY
BEGIN CATCH PRINT CONCAT('T08 expected block: ', ERROR_MESSAGE()); END CATCH;
GO
-- T09: TA records attendance for assigned course (expected SUCCESS)
EXEC dbo.usp_Attendance_Record @UserID=3, @StudentID=1, @CourseID=1, @Status=1;
GO
-- T10: Student reads own attendance (expected SUCCESS, own rows only)
EXEC dbo.usp_Attendance_Get @UserID=4, @CourseID=1;
GO
-- T11: TA reads assigned-course attendance (expected SUCCESS)
EXEC dbo.usp_Attendance_Get @UserID=3, @CourseID=1;
GO
-- T11b: TA reads attendance of an unassigned course (expected BLOCK)
BEGIN TRY EXEC dbo.usp_Attendance_Get @UserID=3, @CourseID=2; END TRY
BEGIN CATCH PRINT CONCAT('T11b expected block: ', ERROR_MESSAGE()); END CATCH;
GO

/* ---------- Restricted views / rosters ---------- */
-- T12: TA reads students of assigned course (restricted columns only)
EXEC dbo.usp_TA_GetStudents @UserID=3, @CourseID=1;
GO
-- T13: TA roster for unassigned course (expected BLOCK)
BEGIN TRY EXEC dbo.usp_TA_GetStudents @UserID=3, @CourseID=2; END TRY
BEGIN CATCH PRINT CONCAT('T13 expected block: ', ERROR_MESSAGE()); END CATCH;
GO
-- T13b: Guest asks for course list (expected BLOCK)
BEGIN TRY EXEC dbo.usp_Course_GetAssigned @UserID=6; END TRY
BEGIN CATCH PRINT CONCAT('T13b expected block: ', ERROR_MESSAGE()); END CATCH;
GO

/* ---------- Inference control (minimum group size = 3) ---------- */
-- T14: Course grade statistics with 3 distinct students (expected SUCCESS)
EXEC dbo.usp_Stats_CourseGrades @UserID=2, @CourseID=1;
GO
-- T15: Course grade statistics with fewer than 3 distinct students (expected BLOCK)
-- Course 2 is not assigned to the instructor, so use Admin (reads only, clearance 4 >= 3)
BEGIN TRY EXEC dbo.usp_Stats_CourseGrades @UserID=1, @CourseID=2; END TRY
BEGIN CATCH PRINT CONCAT('T15 expected inference block: ', ERROR_MESSAGE()); END CATCH;
GO
-- T16: K-safe attendance statistics (student 1: only Course 1 appears; Course 2 has < 3 students)
EXEC dbo.usp_Student_CourseStats @UserID=4;
GO

/* ---------- Audit ---------- */
-- T17: Audit trail (denied attempts have WasAllowed = 0)
SELECT TOP (100) * FROM dbo.AccessAudit ORDER BY AuditID DESC;
GO

SET NOEXEC OFF;
GO
