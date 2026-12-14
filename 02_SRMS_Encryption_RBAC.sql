/* ============================================================================
   Secure Student Records Management System (SRMS)
   INCREMENTAL IMPLEMENTATION SCRIPT (To run after 01_SRMS_Schema.sql)
   Covers:
     1. AES Encryption Setup (Master Key, Certificate, Symmetric Key)
     2. Sample Data with AES Encryption (Grades, Student ID, Phone, Passwords)
     3. The 5 SQL Roles (Admin, Instructor, TA, Student, Guest)
     4. GRANT / REVOKE / DENY Following the Security Matrix
     5. Stored Procedures with Role Verification
     6. Encryption Test Cases
     7. RBAC Test Cases
   ============================================================================ */

USE SecureSRMS;
GO

/* ============================================================================
   1. SET UP AES ENCRYPTION (Master Key, Certificate, Symmetric Key)
   ============================================================================ */

-- 1.1 Create Database Master Key
IF NOT EXISTS (SELECT 1 FROM sys.symmetric_keys WHERE name = N'##MS_DatabaseMasterKey##')
BEGIN
    CREATE MASTER KEY ENCRYPTION BY PASSWORD = N'Str0ng_SRMS_M@sterKey!2026';
END
GO

-- 1.2 Create Certificate protected by the Master Key
IF NOT EXISTS (SELECT 1 FROM sys.certificates WHERE name = N'SRMS_EncryptionCert')
BEGIN
    CREATE CERTIFICATE SRMS_EncryptionCert
        WITH SUBJECT = N'SecureSRMS AES-256 Data Encryption Certificate',
             EXPIRY_DATE = '2030-12-31';
END
GO

-- 1.3 Create AES-256 Symmetric Key protected by the Certificate
IF NOT EXISTS (SELECT 1 FROM sys.symmetric_keys WHERE name = N'SRMS_AES_Key')
BEGIN
    CREATE SYMMETRIC KEY SRMS_AES_Key
        WITH ALGORITHM = AES_256
        ENCRYPTION BY CERTIFICATE SRMS_EncryptionCert;
END
GO


/* ============================================================================
   2. SAMPLE DATA WITH AES ENCRYPTION (Grades, Student ID, Phone, Passwords)
   ============================================================================ */

OPEN SYMMETRIC KEY SRMS_AES_Key
    DECRYPTION BY CERTIFICATE SRMS_EncryptionCert;
GO

DECLARE @KeyGUID UNIQUEIDENTIFIER = KEY_GUID(N'SRMS_AES_Key');

DECLARE @SaltAdmin VARBINARY(16) = CRYPT_GEN_RANDOM(16);
DECLARE @SaltInst  VARBINARY(16) = CRYPT_GEN_RANDOM(16);
DECLARE @SaltTA    VARBINARY(16) = CRYPT_GEN_RANDOM(16);
DECLARE @SaltStu1  VARBINARY(16) = CRYPT_GEN_RANDOM(16);
DECLARE @SaltStu2  VARBINARY(16) = CRYPT_GEN_RANDOM(16);
DECLARE @SaltGuest VARBINARY(16) = CRYPT_GEN_RANDOM(16);

-- 2.1 Insert Users (UsernameEnc & salted SHA2_512 [Password] encrypted with AES)
INSERT INTO dbo.Users (UsernameHash, UsernameEnc, PasswordSalt, [Password], [Role], ClearanceLevel)
VALUES
    -- UserID = 1: Admin
    (HASHBYTES('SHA2_256', LOWER(N'admin1')),
     EncryptByKey(@KeyGUID, N'admin1'),
     @SaltAdmin,
     EncryptByKey(@KeyGUID, HASHBYTES('SHA2_512', @SaltAdmin + CAST(N'Admin@123' AS VARBINARY(100)))),
     N'Admin', 4),

    -- UserID = 2: Instructor
    (HASHBYTES('SHA2_256', LOWER(N'inst1')),
     EncryptByKey(@KeyGUID, N'inst1'),
     @SaltInst,
     EncryptByKey(@KeyGUID, HASHBYTES('SHA2_512', @SaltInst + CAST(N'Inst@123' AS VARBINARY(100)))),
     N'Instructor', 3),

    -- UserID = 3: TA
    (HASHBYTES('SHA2_256', LOWER(N'ta1')),
     EncryptByKey(@KeyGUID, N'ta1'),
     @SaltTA,
     EncryptByKey(@KeyGUID, HASHBYTES('SHA2_512', @SaltTA + CAST(N'Ta@123' AS VARBINARY(100)))),
     N'TA', 3),

    -- UserID = 4: Student 1
    (HASHBYTES('SHA2_256', LOWER(N'stu1')),
     EncryptByKey(@KeyGUID, N'stu1'),
     @SaltStu1,
     EncryptByKey(@KeyGUID, HASHBYTES('SHA2_512', @SaltStu1 + CAST(N'Stu1@123' AS VARBINARY(100)))),
     N'Student', 2),

    -- UserID = 5: Student 2
    (HASHBYTES('SHA2_256', LOWER(N'stu2')),
     EncryptByKey(@KeyGUID, N'stu2'),
     @SaltStu2,
     EncryptByKey(@KeyGUID, HASHBYTES('SHA2_512', @SaltStu2 + CAST(N'Stu2@123' AS VARBINARY(100)))),
     N'Student', 2),

    -- UserID = 6: Guest
    (HASHBYTES('SHA2_256', LOWER(N'guest1')),
     EncryptByKey(@KeyGUID, N'guest1'),
     @SaltGuest,
     EncryptByKey(@KeyGUID, HASHBYTES('SHA2_512', @SaltGuest + CAST(N'Guest@123' AS VARBINARY(100)))),
     N'Guest', 1);

-- 2.2 Insert Students (StudentNumberEnc & PhoneEnc encrypted with AES)
INSERT INTO dbo.Student (StudentNumberEnc, UserID, FullName, Email, PhoneEnc, DOB, Department, ClearanceLevel)
VALUES
    (EncryptByKey(@KeyGUID, N'STU-2026-001'), 4, N'Sara Ahmed',  N'sara.ahmed@univ.edu',  EncryptByKey(@KeyGUID, N'+201001112233'), '2004-05-14', N'Computer Science', 2),
    (EncryptByKey(@KeyGUID, N'STU-2026-002'), 5, N'Omar Khaled', N'omar.khaled@univ.edu', EncryptByKey(@KeyGUID, N'+201004445566'), '2003-11-22', N'Cybersecurity',    2);

-- 2.3 Insert Instructor
INSERT INTO dbo.Instructor (UserID, FullName, Email, ClearanceLevel)
VALUES
    (2, N'Dr. Mona Hassan', N'mona.hassan@univ.edu', 3);

-- 2.4 Insert Courses
INSERT INTO dbo.Course (CourseName, [Description], PublicInfo, Classification)
VALUES
    (N'Database Security', N'RBAC, MLS, Inference, Flow Control, Encryption', N'CS412 - Open for Fall 2026 registration.', 1),
    (N'Network Defense',   N'Firewalls, IDS/IPS, Zero Trust Architecture',      N'CS415 - Prerequisites: Computer Networks.', 1);

-- 2.5 Insert Enrollments
INSERT INTO dbo.Enrollment (StudentID, CourseID)
VALUES
    (1, 1),
    (2, 1),
    (1, 2);

-- 2.6 Insert Course Assignments (Instructor UserID=2 and TA UserID=3 assigned to CourseID=1)
INSERT INTO dbo.CourseAssignment (UserID, CourseID)
VALUES
    (2, 1),
    (3, 1);

-- 2.7 Insert Grades (GradeValueEnc encrypted with AES over DECIMAL(5,2))
INSERT INTO dbo.Grades (StudentID, CourseID, GradeValueEnc, IsPublished, Classification)
VALUES
    (1, 1, EncryptByKey(@KeyGUID, CAST(CAST(94.50 AS DECIMAL(5,2)) AS VARBINARY(16))), 1, 3), -- Published
    (2, 1, EncryptByKey(@KeyGUID, CAST(CAST(87.00 AS DECIMAL(5,2)) AS VARBINARY(16))), 0, 3); -- Unpublished

-- 2.8 Insert Attendance
INSERT INTO dbo.Attendance (StudentID, CourseID, [Status], Classification)
VALUES
    (1, 1, 1, 3),
    (2, 1, 0, 3);

CLOSE SYMMETRIC KEY SRMS_AES_Key;
GO


/* ============================================================================
   3. CREATE THE 5 SQL ROLES (Admin, Instructor, TA, Student, Guest)
   ============================================================================ */

IF DATABASE_PRINCIPAL_ID(N'Admin')      IS NULL CREATE ROLE [Admin];
IF DATABASE_PRINCIPAL_ID(N'Instructor') IS NULL CREATE ROLE [Instructor];
IF DATABASE_PRINCIPAL_ID(N'TA')         IS NULL CREATE ROLE [TA];
IF DATABASE_PRINCIPAL_ID(N'Student')    IS NULL CREATE ROLE [Student];
IF DATABASE_PRINCIPAL_ID(N'Guest')      IS NULL CREATE ROLE [Guest];
GO


/* ============================================================================
   4. WRITE GRANT / REVOKE / DENY FOLLOWING THE SECURITY MATRIX
   ============================================================================ */

-- 4.1 Block direct table access on sensitive tables so operations go through role-checked procedures
DENY SELECT, INSERT, UPDATE, DELETE ON dbo.Users      TO [Instructor], [TA], [Student], [Guest];
DENY SELECT, INSERT, UPDATE, DELETE ON dbo.Student    TO [TA], [Student], [Guest];
DENY SELECT, INSERT, UPDATE, DELETE ON dbo.Grades     TO [TA], [Student], [Guest];
DENY SELECT, INSERT, UPDATE, DELETE ON dbo.Attendance TO [Student], [Guest];

-- 4.2 View public course info: Allowed for all 5 roles
GRANT SELECT ON dbo.Course TO [Admin], [Instructor], [TA], [Student], [Guest];

-- 4.3 Manage users & full database control: Admin only
GRANT CONTROL ON DATABASE::SecureSRMS TO [Admin];

-- 4.4 Encryption key/certificate permissions for roles that decrypt data via procedures
GRANT VIEW DEFINITION ON SYMMETRIC KEY::SRMS_AES_Key TO [Admin], [Instructor], [TA], [Student];
GRANT CONTROL ON CERTIFICATE::SRMS_EncryptionCert      TO [Admin], [Instructor], [TA], [Student];
REVOKE VIEW DEFINITION ON SYMMETRIC KEY::SRMS_AES_Key FROM [Guest];
DENY   CONTROL ON CERTIFICATE::SRMS_EncryptionCert    TO [Guest];
GO


/* ============================================================================
   5. STORED PROCEDURES THAT CHECK THE USER'S ROLE
   ============================================================================ */

/* 5.1 View Public Course Info (Allowed: Admin, Instructor, TA, Student, Guest) */
CREATE OR ALTER PROCEDURE dbo.usp_ViewPublicCourseInfo
    @CallerUserID INT
AS
BEGIN
    SET NOCOUNT ON;
    DECLARE @Role NVARCHAR(20);
    SELECT @Role = [Role] FROM dbo.Users WHERE UserID = @CallerUserID;

    IF @Role NOT IN (N'Admin', N'Instructor', N'TA', N'Student', N'Guest')
    BEGIN
        RAISERROR(N'Access Denied: Invalid user or role.', 16, 1);
        RETURN;
    END

    SELECT CourseID,
           CourseName,
           PublicInfo,
           CASE WHEN @Role <> N'Guest' THEN [Description] ELSE NULL END AS [Description]
    FROM dbo.Course;
END
GO

/* 5.2 View Own Profile (Allowed: Admin, Instructor, TA, Student | Denied: Guest) */
CREATE OR ALTER PROCEDURE dbo.usp_ViewOwnProfile
    @CallerUserID INT
AS
BEGIN
    SET NOCOUNT ON;
    DECLARE @Role NVARCHAR(20);
    SELECT @Role = [Role] FROM dbo.Users WHERE UserID = @CallerUserID;

    IF @Role IS NULL OR @Role = N'Guest'
    BEGIN
        RAISERROR(N'Access Denied: Guest cannot view profiles.', 16, 1);
        RETURN;
    END

    OPEN SYMMETRIC KEY SRMS_AES_Key DECRYPTION BY CERTIFICATE SRMS_EncryptionCert;

    IF EXISTS (SELECT 1 FROM dbo.Student WHERE UserID = @CallerUserID)
    BEGIN
        SELECT s.StudentID,
               CAST(DecryptByKey(s.StudentNumberEnc) AS NVARCHAR(50)) AS StudentNumber,
               s.FullName,
               s.Email,
               CAST(DecryptByKey(s.PhoneEnc) AS NVARCHAR(20)) AS Phone,
               s.DOB,
               s.Department,
               s.ClearanceLevel
        FROM dbo.Student s
        WHERE s.UserID = @CallerUserID;
    END
    ELSE IF @Role = N'Instructor'
    BEGIN
        SELECT i.InstructorID, i.FullName, i.Email, i.ClearanceLevel
        FROM dbo.Instructor i
        WHERE i.UserID = @CallerUserID;
    END
    ELSE
    BEGIN
        SELECT u.UserID,
               CAST(DecryptByKey(u.UsernameEnc) AS NVARCHAR(50)) AS Username,
               u.[Role],
               u.ClearanceLevel
        FROM dbo.Users u
        WHERE u.UserID = @CallerUserID;
    END

    CLOSE SYMMETRIC KEY SRMS_AES_Key;
END
GO

/* 5.3 Edit Own Profile (Allowed: Admin, Instructor, TA | Denied: Student, Guest) */
CREATE OR ALTER PROCEDURE dbo.usp_EditOwnProfile
    @CallerUserID INT,
    @NewFullName  NVARCHAR(100),
    @NewEmail     NVARCHAR(100)
AS
BEGIN
    SET NOCOUNT ON;
    DECLARE @Role NVARCHAR(20);
    SELECT @Role = [Role] FROM dbo.Users WHERE UserID = @CallerUserID;

    IF @Role NOT IN (N'Admin', N'Instructor', N'TA')
    BEGIN
        RAISERROR(N'Access Denied: Role %s cannot edit profiles.', 16, 1, @Role);
        RETURN;
    END

    IF @Role = N'Instructor'
    BEGIN
        UPDATE dbo.Instructor
        SET FullName = @NewFullName, Email = @NewEmail
        WHERE UserID = @CallerUserID;
    END
    ELSE IF EXISTS (SELECT 1 FROM dbo.Student WHERE UserID = @CallerUserID)
    BEGIN
        UPDATE dbo.Student
        SET FullName = @NewFullName, Email = @NewEmail
        WHERE UserID = @CallerUserID;
    END
END
GO

/* 5.4 View Grades (Allowed: Admin, Instructor; Student sees own published grades | Denied: TA, Guest) */
CREATE OR ALTER PROCEDURE dbo.usp_ViewGrades
    @CallerUserID INT,
    @CourseID     INT = NULL
AS
BEGIN
    SET NOCOUNT ON;
    DECLARE @Role NVARCHAR(20);
    SELECT @Role = [Role] FROM dbo.Users WHERE UserID = @CallerUserID;

    IF @Role IN (N'TA', N'Guest') OR @Role IS NULL
    BEGIN
        RAISERROR(N'Access Denied: Role %s cannot view grades.', 16, 1, @Role);
        RETURN;
    END

    OPEN SYMMETRIC KEY SRMS_AES_Key DECRYPTION BY CERTIFICATE SRMS_EncryptionCert;

    IF @Role = N'Admin'
    BEGIN
        SELECT g.GradeID, g.StudentID, g.CourseID,
               CAST(DecryptByKey(g.GradeValueEnc) AS DECIMAL(5,2)) AS GradeValue,
               g.DateEntered, g.IsPublished
        FROM dbo.Grades g
        WHERE (@CourseID IS NULL OR g.CourseID = @CourseID);
    END
    ELSE IF @Role = N'Instructor'
    BEGIN
        SELECT g.GradeID, g.StudentID, g.CourseID,
               CAST(DecryptByKey(g.GradeValueEnc) AS DECIMAL(5,2)) AS GradeValue,
               g.DateEntered, g.IsPublished
        FROM dbo.Grades g
        INNER JOIN dbo.CourseAssignment ca ON ca.CourseID = g.CourseID
        WHERE ca.UserID = @CallerUserID
          AND (@CourseID IS NULL OR g.CourseID = @CourseID);
    END
    ELSE IF @Role = N'Student'
    BEGIN
        SELECT g.GradeID, c.CourseName,
               CAST(DecryptByKey(g.GradeValueEnc) AS DECIMAL(5,2)) AS GradeValue,
               g.DateEntered
        FROM dbo.Grades g
        INNER JOIN dbo.Student s ON s.StudentID = g.StudentID
        INNER JOIN dbo.Course c  ON c.CourseID = g.CourseID
        WHERE s.UserID = @CallerUserID
          AND g.IsPublished = 1;
    END

    CLOSE SYMMETRIC KEY SRMS_AES_Key;
END
GO

/* 5.5 Edit Grades (Allowed: Admin, Instructor | Denied: TA, Student, Guest) */
CREATE OR ALTER PROCEDURE dbo.usp_UpsertGrade
    @CallerUserID INT,
    @StudentID    INT,
    @CourseID     INT,
    @GradeValue   DECIMAL(5,2),
    @IsPublished  BIT = 0
AS
BEGIN
    SET NOCOUNT ON;
    DECLARE @Role NVARCHAR(20);
    SELECT @Role = [Role] FROM dbo.Users WHERE UserID = @CallerUserID;

    IF @Role NOT IN (N'Admin', N'Instructor')
    BEGIN
        RAISERROR(N'Access Denied: Only Admin or Instructor can edit grades.', 16, 1);
        RETURN;
    END

    IF @Role = N'Instructor' AND NOT EXISTS (
        SELECT 1 FROM dbo.CourseAssignment WHERE UserID = @CallerUserID AND CourseID = @CourseID
    )
    BEGIN
        RAISERROR(N'Access Denied: Instructor is not assigned to CourseID %d.', 16, 1, @CourseID);
        RETURN;
    END

    OPEN SYMMETRIC KEY SRMS_AES_Key DECRYPTION BY CERTIFICATE SRMS_EncryptionCert;
    DECLARE @EncGrade VARBINARY(256) = EncryptByKey(KEY_GUID(N'SRMS_AES_Key'), CAST(@GradeValue AS VARBINARY(16)));
    CLOSE SYMMETRIC KEY SRMS_AES_Key;

    IF EXISTS (SELECT 1 FROM dbo.Grades WHERE StudentID = @StudentID AND CourseID = @CourseID)
    BEGIN
        UPDATE dbo.Grades
        SET GradeValueEnc = @EncGrade,
            IsPublished   = @IsPublished,
            DateEntered   = GETDATE()
        WHERE StudentID = @StudentID AND CourseID = @CourseID;
    END
    ELSE
    BEGIN
        INSERT INTO dbo.Grades (StudentID, CourseID, GradeValueEnc, IsPublished, Classification)
        VALUES (@StudentID, @CourseID, @EncGrade, @IsPublished, 3);
    END
END
GO

/* 5.6 View Attendance (Allowed: Admin, Instructor, TA, Student [own] | Denied: Guest) */
CREATE OR ALTER PROCEDURE dbo.usp_ViewAttendance
    @CallerUserID INT,
    @CourseID     INT = NULL
AS
BEGIN
    SET NOCOUNT ON;
    DECLARE @Role NVARCHAR(20);
    SELECT @Role = [Role] FROM dbo.Users WHERE UserID = @CallerUserID;

    IF @Role = N'Guest' OR @Role IS NULL
    BEGIN
        RAISERROR(N'Access Denied: Guest cannot view attendance.', 16, 1);
        RETURN;
    END

    IF @Role = N'Admin'
    BEGIN
        SELECT AttendanceID, StudentID, CourseID, [Status], DateRecorded
        FROM dbo.Attendance
        WHERE (@CourseID IS NULL OR CourseID = @CourseID);
    END
    ELSE IF @Role IN (N'Instructor', N'TA')
    BEGIN
        SELECT a.AttendanceID, a.StudentID, a.CourseID, a.[Status], a.DateRecorded
        FROM dbo.Attendance a
        INNER JOIN dbo.CourseAssignment ca ON ca.CourseID = a.CourseID
        WHERE ca.UserID = @CallerUserID
          AND (@CourseID IS NULL OR a.CourseID = @CourseID);
    END
    ELSE IF @Role = N'Student'
    BEGIN
        SELECT a.AttendanceID, c.CourseName, a.[Status], a.DateRecorded
        FROM dbo.Attendance a
        INNER JOIN dbo.Student s ON s.StudentID = a.StudentID
        INNER JOIN dbo.Course c  ON c.CourseID = a.CourseID
        WHERE s.UserID = @CallerUserID;
    END
END
GO

/* 5.7 Edit Attendance (Allowed: Admin, Instructor, TA | Denied: Student, Guest) */
CREATE OR ALTER PROCEDURE dbo.usp_RecordAttendance
    @CallerUserID INT,
    @StudentID    INT,
    @CourseID     INT,
    @Status       BIT
AS
BEGIN
    SET NOCOUNT ON;
    DECLARE @Role NVARCHAR(20);
    SELECT @Role = [Role] FROM dbo.Users WHERE UserID = @CallerUserID;

    IF @Role NOT IN (N'Admin', N'Instructor', N'TA')
    BEGIN
        RAISERROR(N'Access Denied: Role %s cannot edit attendance.', 16, 1, @Role);
        RETURN;
    END

    IF @Role IN (N'Instructor', N'TA') AND NOT EXISTS (
        SELECT 1 FROM dbo.CourseAssignment WHERE UserID = @CallerUserID AND CourseID = @CourseID
    )
    BEGIN
        RAISERROR(N'Access Denied: Not assigned to CourseID %d.', 16, 1, @CourseID);
        RETURN;
    END

    INSERT INTO dbo.Attendance (StudentID, CourseID, [Status], Classification)
    VALUES (@StudentID, @CourseID, @Status, 3);
END
GO

/* 5.8 Manage Users (Allowed: Admin ONLY | Denied: Instructor, TA, Student, Guest) */
CREATE OR ALTER PROCEDURE dbo.usp_AdminUpdateUserRole
    @CallerUserID INT,
    @TargetUserID INT,
    @NewRole      NVARCHAR(20),
    @NewClearance INT
AS
BEGIN
    SET NOCOUNT ON;
    DECLARE @Role NVARCHAR(20);
    SELECT @Role = [Role] FROM dbo.Users WHERE UserID = @CallerUserID;

    IF @Role <> N'Admin'
    BEGIN
        RAISERROR(N'Access Denied: Only Admin can manage users.', 16, 1);
        RETURN;
    END

    UPDATE dbo.Users
    SET [Role] = @NewRole,
        ClearanceLevel = @NewClearance
    WHERE UserID = @TargetUserID;
END
GO

-- Apply GRANT / DENY EXECUTE on Stored Procedures matching the Security Matrix
GRANT EXECUTE ON dbo.usp_ViewPublicCourseInfo TO [Admin], [Instructor], [TA], [Student], [Guest];
GRANT EXECUTE ON dbo.usp_ViewOwnProfile       TO [Admin], [Instructor], [TA], [Student];
GRANT EXECUTE ON dbo.usp_EditOwnProfile       TO [Admin], [Instructor], [TA];
GRANT EXECUTE ON dbo.usp_ViewGrades           TO [Admin], [Instructor], [Student];
GRANT EXECUTE ON dbo.usp_UpsertGrade          TO [Admin], [Instructor];
GRANT EXECUTE ON dbo.usp_ViewAttendance       TO [Admin], [Instructor], [TA], [Student];
GRANT EXECUTE ON dbo.usp_RecordAttendance     TO [Admin], [Instructor], [TA];
GRANT EXECUTE ON dbo.usp_AdminUpdateUserRole  TO [Admin];

DENY EXECUTE ON dbo.usp_ViewOwnProfile      TO [Guest];
DENY EXECUTE ON dbo.usp_EditOwnProfile      TO [Student], [Guest];
DENY EXECUTE ON dbo.usp_ViewGrades          TO [TA], [Guest];
DENY EXECUTE ON dbo.usp_UpsertGrade         TO [TA], [Student], [Guest];
DENY EXECUTE ON dbo.usp_ViewAttendance      TO [Guest];
DENY EXECUTE ON dbo.usp_RecordAttendance    TO [Student], [Guest];
DENY EXECUTE ON dbo.usp_AdminUpdateUserRole TO [Instructor], [TA], [Student], [Guest];
GO


/* ============================================================================
   6. ENCRYPTION TEST CASES
   ============================================================================ */

-- TC-ENC-01: Ciphertext at Rest Check (Key Closed)
-- Expected: Encrypted columns return unreadable binary (0x...) values.
SELECT UserID, UsernameEnc, [Password], [Role] FROM dbo.Users;
SELECT StudentID, StudentNumberEnc, FullName, PhoneEnc FROM dbo.Student;
SELECT GradeID, StudentID, CourseID, GradeValueEnc FROM dbo.Grades;
GO

-- TC-ENC-02: Authorized Decryption Check (Key Opened with Certificate)
-- Expected: Original plaintext values ('admin1', 'STU-2026-001', '+201001112233', 94.50) are returned.
OPEN SYMMETRIC KEY SRMS_AES_Key DECRYPTION BY CERTIFICATE SRMS_EncryptionCert;

SELECT UserID,
       CAST(DecryptByKey(UsernameEnc) AS NVARCHAR(50)) AS DecryptedUsername,
       [Role]
FROM dbo.Users;

SELECT StudentID,
       CAST(DecryptByKey(StudentNumberEnc) AS NVARCHAR(50)) AS DecryptedStudentID,
       FullName,
       CAST(DecryptByKey(PhoneEnc) AS NVARCHAR(20)) AS DecryptedPhone
FROM dbo.Student;

SELECT GradeID, StudentID, CourseID,
       CAST(DecryptByKey(GradeValueEnc) AS DECIMAL(5,2)) AS DecryptedGrade
FROM dbo.Grades;

CLOSE SYMMETRIC KEY SRMS_AES_Key;
GO

-- TC-ENC-03: Salted Password Hash & Decryption Verification
-- Expected: Matches UserID = 4 ('stu1') when valid password 'Stu1@123' is tested.
DECLARE @InputUser NVARCHAR(50) = N'stu1';
DECLARE @InputPass NVARCHAR(50) = N'Stu1@123';

OPEN SYMMETRIC KEY SRMS_AES_Key DECRYPTION BY CERTIFICATE SRMS_EncryptionCert;

SELECT UserID, [Role], ClearanceLevel
FROM dbo.Users
WHERE UsernameHash = HASHBYTES('SHA2_256', LOWER(@InputUser))
  AND DecryptByKey([Password]) = HASHBYTES('SHA2_512', PasswordSalt + CAST(@InputPass AS VARBINARY(100)));

CLOSE SYMMETRIC KEY SRMS_AES_Key;
GO


/* ============================================================================
   7. RBAC TEST CASES
   ============================================================================ */

-- Create loginless database users mapped to each of the 5 SQL roles
IF DATABASE_PRINCIPAL_ID(N'TestAdmin')      IS NULL BEGIN CREATE USER TestAdmin      WITHOUT LOGIN; ALTER ROLE [Admin]      ADD MEMBER TestAdmin;      END
IF DATABASE_PRINCIPAL_ID(N'TestInstructor') IS NULL BEGIN CREATE USER TestInstructor WITHOUT LOGIN; ALTER ROLE [Instructor] ADD MEMBER TestInstructor; END
IF DATABASE_PRINCIPAL_ID(N'TestTA')         IS NULL BEGIN CREATE USER TestTA         WITHOUT LOGIN; ALTER ROLE [TA]         ADD MEMBER TestTA;         END
IF DATABASE_PRINCIPAL_ID(N'TestStudent')    IS NULL BEGIN CREATE USER TestStudent    WITHOUT LOGIN; ALTER ROLE [Student]    ADD MEMBER TestStudent;    END
IF DATABASE_PRINCIPAL_ID(N'TestGuest')      IS NULL BEGIN CREATE USER TestGuest      WITHOUT LOGIN; ALTER ROLE [Guest]      ADD MEMBER TestGuest;      END
GO

-- TC-RBAC-01: Guest Role (Allowed: Public Course Info | Denied: Profile, Grades, Attendance)
EXECUTE AS USER = 'TestGuest';
    EXEC dbo.usp_ViewPublicCourseInfo @CallerUserID = 6; -- PASS
    EXEC dbo.usp_ViewOwnProfile       @CallerUserID = 6; -- FAIL (DENIED)
    EXEC dbo.usp_ViewGrades           @CallerUserID = 6; -- FAIL (DENIED)
REVERT;
GO

-- TC-RBAC-02: Student Role (Allowed: Own Profile, Own Attendance, Published Grades | Denied: Edit Profile/Grades)
EXECUTE AS USER = 'TestStudent';
    EXEC dbo.usp_ViewOwnProfile @CallerUserID = 4; -- PASS
    EXEC dbo.usp_ViewAttendance @CallerUserID = 4; -- PASS
    EXEC dbo.usp_ViewGrades     @CallerUserID = 4; -- PASS (returns published GradeID=1 only)
    EXEC dbo.usp_EditOwnProfile @CallerUserID = 4, @NewFullName = N'Test', @NewEmail = N'test@univ.edu'; -- FAIL (DENIED)
    EXEC dbo.usp_UpsertGrade    @CallerUserID = 4, @StudentID = 1, @CourseID = 1, @GradeValue = 100;   -- FAIL (DENIED)
REVERT;
GO

-- TC-RBAC-03: TA Role (Allowed: View/Edit Attendance | Denied: View/Edit Grades)
EXECUTE AS USER = 'TestTA';
    EXEC dbo.usp_RecordAttendance @CallerUserID = 3, @StudentID = 1, @CourseID = 1, @Status = 1; -- PASS
    EXEC dbo.usp_ViewAttendance   @CallerUserID = 3, @CourseID = 1; -- PASS
    EXEC dbo.usp_ViewGrades       @CallerUserID = 3, @CourseID = 1; -- FAIL (DENIED)
REVERT;
GO

-- TC-RBAC-04: Instructor Role (Allowed: View/Edit Grades & Attendance | Denied: Manage Users)
EXECUTE AS USER = 'TestInstructor';
    EXEC dbo.usp_UpsertGrade         @CallerUserID = 2, @StudentID = 2, @CourseID = 1, @GradeValue = 89.50, @IsPublished = 1; -- PASS
    EXEC dbo.usp_ViewGrades          @CallerUserID = 2, @CourseID = 1; -- PASS
    EXEC dbo.usp_AdminUpdateUserRole @CallerUserID = 2, @TargetUserID = 4, @NewRole = N'Admin', @NewClearance = 4; -- FAIL (DENIED)
REVERT;
GO

-- TC-RBAC-05: Admin Role (Allowed: Manage Users & All Operations)
EXECUTE AS USER = 'TestAdmin';
    EXEC dbo.usp_AdminUpdateUserRole @CallerUserID = 1, @TargetUserID = 5, @NewRole = N'TA', @NewClearance = 3; -- PASS
    SELECT UserID, [Role], ClearanceLevel FROM dbo.Users WHERE UserID = 5;
REVERT;
GO