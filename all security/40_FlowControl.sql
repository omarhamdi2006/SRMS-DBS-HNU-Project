/* ============================================================
   MEMBER 4 - FLOW CONTROL
   Prevent classified information from flowing to lower levels.

   Run order: 01 -> 02 -> 30_MLS_Inference.sql -> THIS FILE
   (uses dbo.fn_CanRead and dbo.usp_Audit_Log from Member 3 and the
    SQL roles Admin / Instructor / TA / Student / Guest from Member 2)
   ============================================================ */
SET ANSI_NULLS ON;
SET QUOTED_IDENTIFIER ON;
GO
USE SecureSRMS;
GO
SET NOCOUNT ON;
GO

/* Fail early with a clear message if Member 3's objects are missing */
IF OBJECT_ID(N'dbo.usp_Audit_Log', N'P') IS NULL OR OBJECT_ID(N'dbo.fn_CanRead', N'FN') IS NULL
    THROW 52000, 'Run 30_MLS_Inference.sql before 40_FlowControl.sql.', 1;
GO

IF DATABASE_PRINCIPAL_ID(N'Admin')      IS NULL CREATE ROLE [Admin];
IF DATABASE_PRINCIPAL_ID(N'Instructor') IS NULL CREATE ROLE [Instructor];
IF DATABASE_PRINCIPAL_ID(N'TA')         IS NULL CREATE ROLE [TA];
IF DATABASE_PRINCIPAL_ID(N'Student')    IS NULL CREATE ROLE [Student];
IF DATABASE_PRINCIPAL_ID(N'Guest')      IS NULL CREATE ROLE [Guest];
GO

/* ---------- Classification map for SRMS objects ---------- */
IF OBJECT_ID(N'dbo.ObjectClassification', N'U') IS NULL
BEGIN
    CREATE TABLE dbo.ObjectClassification (
        ObjectName     SYSNAME NOT NULL PRIMARY KEY,
        Classification INT     NOT NULL CHECK (Classification BETWEEN 1 AND 4)
    );
END;
GO

MERGE dbo.ObjectClassification AS t
USING (VALUES
    (N'Users', 4), (N'Grades', 3), (N'Attendance', 3), (N'Student', 2),
    (N'Instructor', 2), (N'Enrollment', 2), (N'CourseAssignment', 2), (N'Course', 1)
) AS s (ObjectName, Classification)
ON t.ObjectName = s.ObjectName
WHEN MATCHED THEN UPDATE SET Classification = s.Classification
WHEN NOT MATCHED THEN INSERT (ObjectName, Classification) VALUES (s.ObjectName, s.Classification);
GO

/* ---------- Flow rule: only upward or same level ---------- */
CREATE OR ALTER FUNCTION dbo.fn_CanFlow
    (@SourceClassification INT, @DestinationClassification INT)
RETURNS BIT
AS
BEGIN
    RETURN CASE WHEN @DestinationClassification >= @SourceClassification THEN 1 ELSE 0 END;
END;
GO

/* Used by the GUI to decide which panels need copy/export protection */
CREATE OR ALTER PROCEDURE dbo.usp_Flow_GetClassification
    @ObjectName SYSNAME
AS
BEGIN
    SET NOCOUNT ON;
    IF NOT EXISTS (SELECT 1 FROM dbo.ObjectClassification WHERE ObjectName = @ObjectName)
        THROW 52011, 'Unknown object classification.', 1;
    SELECT ObjectName, Classification FROM dbo.ObjectClassification WHERE ObjectName = @ObjectName;
END;
GO

/* ---------- Controlled data movement (authorizes + audits the flow) ---------- */
CREATE OR ALTER PROCEDURE dbo.usp_Flow_CopyData
    @UserID INT, @SourceObject SYSNAME, @DestinationObject SYSNAME
AS
BEGIN
    SET NOCOUNT ON;
    DECLARE @Role NVARCHAR(20), @Clearance INT, @Src INT, @Dst INT;
    SELECT @Role = [Role], @Clearance = ClearanceLevel FROM dbo.Users WHERE UserID = @UserID;
    IF @Role IS NULL
        THROW 52001, 'Invalid UserID.', 1;
    IF @Role NOT IN (N'Admin', N'Instructor')
    BEGIN
        EXEC dbo.usp_Audit_Log @UserID, N'FLOW_COPY_DENIED', @SourceObject, N'Role is not allowed to move data.', 0;
        THROW 52002, 'Only Admin/Instructor may request data movement.', 1;
    END;

    SELECT @Src = Classification FROM dbo.ObjectClassification WHERE ObjectName = @SourceObject;
    SELECT @Dst = Classification FROM dbo.ObjectClassification WHERE ObjectName = @DestinationObject;
    IF @Src IS NULL OR @Dst IS NULL
        THROW 52003, 'Unknown source or destination object.', 1;

    IF dbo.fn_CanRead(@Clearance, @Src) = 0
    BEGIN
        EXEC dbo.usp_Audit_Log @UserID, N'FLOW_COPY_DENIED', @SourceObject, N'User clearance cannot read source.', 0;
        THROW 52004, 'Insufficient clearance to read source.', 1;
    END;

    IF dbo.fn_CanFlow(@Src, @Dst) = 0
    BEGIN
        DECLARE @Msg NVARCHAR(1000) = CONCAT(N'Down-flow blocked: ', @SourceObject, N' -> ', @DestinationObject);
        EXEC dbo.usp_Audit_Log @UserID, N'FLOW_COPY_DENIED', @SourceObject, @Msg, 0;
        THROW 52005, 'Flow Control blocked downward data movement.', 1;
    END;

    DECLARE @Ok NVARCHAR(1000) = CONCAT(N'Authorized flow: ', @SourceObject, N' -> ', @DestinationObject,
                                        N'. Approved transfer request; no generic table copy executed.');
    EXEC dbo.usp_Audit_Log @UserID, N'FLOW_COPY_ALLOWED', @SourceObject, @Ok, 1;

    SELECT N'Flow allowed' AS Result, @SourceObject AS SourceObject, @DestinationObject AS DestinationObject,
           @Src AS SourceClassification, @Dst AS DestinationClassification;
END;
GO

/* ---------- Publish a public course note only from an Unclassified source ---------- */
CREATE OR ALTER PROCEDURE dbo.usp_Flow_PublishCourseNote
    @UserID INT, @CourseID INT, @SourceClassification INT, @PublicNote NVARCHAR(MAX)
AS
BEGIN
    SET NOCOUNT ON;
    DECLARE @Role NVARCHAR(20), @Clearance INT, @CourseClass INT;
    SELECT @Role = [Role], @Clearance = ClearanceLevel FROM dbo.Users WHERE UserID = @UserID;
    IF @Role IS NULL
        THROW 52014, 'Invalid UserID.', 1;
    IF @Role NOT IN (N'Admin', N'Instructor')
    BEGIN
        EXEC dbo.usp_Audit_Log @UserID, N'FLOW_PUBLISH_DENIED', N'Course', N'Role is not allowed.', 0;
        THROW 52006, 'Only Admin/Instructor may publish course notes.', 1;
    END;
    IF @SourceClassification IS NULL OR @SourceClassification NOT BETWEEN 1 AND 4
        THROW 52015, 'Source classification must be between 1 and 4.', 1;

    SELECT @CourseClass = Classification FROM dbo.Course WHERE CourseID = @CourseID;
    IF @CourseClass IS NULL
        THROW 52007, 'Course not found.', 1;

    IF dbo.fn_CanRead(@Clearance, @SourceClassification) = 0
    BEGIN
        EXEC dbo.usp_Audit_Log @UserID, N'FLOW_PUBLISH_DENIED', N'Course', N'Cannot read source classification.', 0;
        THROW 52008, 'Insufficient clearance for source classification.', 1;
    END;

    IF dbo.fn_CanFlow(@SourceClassification, @CourseClass) = 0
    BEGIN
        EXEC dbo.usp_Audit_Log @UserID, N'FLOW_PUBLISH_DENIED', N'Course',
             N'Attempted to publish classified data to a lower-classified course.', 0;
        THROW 52009, 'Flow Control blocked publishing classified data to Course.', 1;
    END;

    UPDATE dbo.Course SET PublicInfo = @PublicNote WHERE CourseID = @CourseID;
    EXEC dbo.usp_Audit_Log @UserID, N'FLOW_PUBLISH_ALLOWED', N'Course', N'Public course note published.', 1;
END;
GO

/* ---------- GUI/export action control (export, print, save, copy) ---------- */
CREATE OR ALTER PROCEDURE dbo.usp_Flow_CheckGuiAction
    @UserID INT, @ObjectName SYSNAME, @ActionName NVARCHAR(20)
AS
BEGIN
    SET NOCOUNT ON;
    DECLARE @Class INT, @Role NVARCHAR(20), @Clearance INT, @Action NVARCHAR(20), @Msg NVARCHAR(1000);
    SELECT @Role = [Role], @Clearance = ClearanceLevel FROM dbo.Users WHERE UserID = @UserID;
    SELECT @Class = Classification FROM dbo.ObjectClassification WHERE ObjectName = @ObjectName;
    SET @Action = UPPER(@ActionName);

    IF @Role IS NULL
        THROW 52010, 'Invalid UserID.', 1;
    IF @Class IS NULL
        THROW 52011, 'Unknown object classification.', 1;
    IF @Action NOT IN (N'EXPORT', N'PRINT', N'SAVE', N'COPY')
        THROW 52012, 'Unsupported GUI action.', 1;

    IF @Class >= 3
    BEGIN
        SET @Msg = CONCAT(N'GUI action ', @Action, N' blocked for classified data.');
        EXEC dbo.usp_Audit_Log @UserID, N'FLOW_GUI_DENIED', @ObjectName, @Msg, 0;
        THROW 52013, 'GUI action blocked for Secret/Top Secret data.', 1;
    END;

    IF dbo.fn_CanRead(@Clearance, @Class) = 0
    BEGIN
        SET @Msg = CONCAT(N'GUI action ', @Action, N' blocked: user cannot read this classification.');
        EXEC dbo.usp_Audit_Log @UserID, N'FLOW_GUI_DENIED', @ObjectName, @Msg, 0;
        THROW 52016, 'No Read Up: insufficient clearance for this object.', 1;
    END;

    SET @Msg = CONCAT(N'GUI action ', @Action, N' allowed.');
    EXEC dbo.usp_Audit_Log @UserID, N'FLOW_GUI_ALLOWED', @ObjectName, @Msg, 1;
    SELECT N'GUI action allowed' AS Result, @ObjectName AS ObjectName, @Action AS ActionName;
END;
GO

CREATE OR ALTER VIEW dbo.vw_FlowViolations
AS
SELECT AuditID, UserID, ActionName, ObjectName, Details, AuditTime
FROM dbo.AccessAudit
WHERE WasAllowed = 0 AND ActionName LIKE N'FLOW%';
GO

/* ---------- Permissions ---------- */
GRANT EXECUTE ON dbo.usp_Flow_CopyData          TO [Admin], [Instructor];
GRANT EXECUTE ON dbo.usp_Flow_PublishCourseNote TO [Admin], [Instructor];
GRANT EXECUTE ON dbo.usp_Flow_CheckGuiAction    TO [Admin], [Instructor], [TA], [Student], [Guest];
GRANT EXECUTE ON dbo.usp_Flow_GetClassification TO [Admin], [Instructor], [TA], [Student], [Guest];
GRANT SELECT  ON dbo.vw_FlowViolations          TO [Admin];
DENY  SELECT  ON dbo.vw_FlowViolations          TO [Instructor], [TA], [Student], [Guest];
GO

PRINT 'Member 4 Flow Control installed successfully.';
GO
