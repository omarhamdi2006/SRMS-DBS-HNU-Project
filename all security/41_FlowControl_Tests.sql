/* ============================================================
   MEMBER 4 - FLOW CONTROL TEST CASES
   IDs: Admin=1, Instructor=2, TA=3, Student=4, Guest=6. Course 1 exists.
   Run after 30_MLS_Inference.sql and 40_FlowControl.sql.
   ============================================================ */
SET ANSI_NULLS ON;
SET QUOTED_IDENTIFIER ON;
GO
USE SecureSRMS;
GO
SET NOCOUNT ON;
GO

/* ---------- GUI action policy ---------- */
-- F01: Student exports Secret Grades (expected BLOCK)
BEGIN TRY EXEC dbo.usp_Flow_CheckGuiAction @UserID=4, @ObjectName=N'Grades', @ActionName=N'EXPORT'; END TRY
BEGIN CATCH PRINT CONCAT('F01 expected block: ', ERROR_MESSAGE()); END CATCH;
GO
-- F02: Instructor prints Secret Attendance (expected BLOCK)
BEGIN TRY EXEC dbo.usp_Flow_CheckGuiAction @UserID=2, @ObjectName=N'Attendance', @ActionName=N'PRINT'; END TRY
BEGIN CATCH PRINT CONCAT('F02 expected block: ', ERROR_MESSAGE()); END CATCH;
GO
-- F03: Instructor copies Secret Grades (expected BLOCK)
BEGIN TRY EXEC dbo.usp_Flow_CheckGuiAction @UserID=2, @ObjectName=N'Grades', @ActionName=N'COPY'; END TRY
BEGIN CATCH PRINT CONCAT('F03 expected block: ', ERROR_MESSAGE()); END CATCH;
GO
-- F03b: Admin (Top Secret) saves Top Secret Users table (expected BLOCK)
BEGIN TRY EXEC dbo.usp_Flow_CheckGuiAction @UserID=1, @ObjectName=N'Users', @ActionName=N'SAVE'; END TRY
BEGIN CATCH PRINT CONCAT('F03b expected block: ', ERROR_MESSAGE()); END CATCH;
GO
-- F04: TA exports Confidential Student directory (expected ALLOW)
EXEC dbo.usp_Flow_CheckGuiAction @UserID=3, @ObjectName=N'Student', @ActionName=N'EXPORT';
GO
-- F05: Guest exports Unclassified Course information (expected ALLOW)
EXEC dbo.usp_Flow_CheckGuiAction @UserID=6, @ObjectName=N'Course', @ActionName=N'EXPORT';
GO
-- F05b: Guest exports Confidential Student data (expected BLOCK - No Read Up)
BEGIN TRY EXEC dbo.usp_Flow_CheckGuiAction @UserID=6, @ObjectName=N'Student', @ActionName=N'EXPORT'; END TRY
BEGIN CATCH PRINT CONCAT('F05b expected block: ', ERROR_MESSAGE()); END CATCH;
GO
-- F05c: Unsupported action (expected BLOCK)
BEGIN TRY EXEC dbo.usp_Flow_CheckGuiAction @UserID=2, @ObjectName=N'Course', @ActionName=N'EMAIL'; END TRY
BEGIN CATCH PRINT CONCAT('F05c expected block: ', ERROR_MESSAGE()); END CATCH;
GO

/* ---------- Down-flow prevention ---------- */
-- F06: Grades (3) -> Course (1), downward flow (expected BLOCK)
BEGIN TRY EXEC dbo.usp_Flow_CopyData @UserID=2, @SourceObject=N'Grades', @DestinationObject=N'Course'; END TRY
BEGIN CATCH PRINT CONCAT('F06 expected block: ', ERROR_MESSAGE()); END CATCH;
GO
-- F07: Attendance (3) -> Student (2), downward flow (expected BLOCK)
BEGIN TRY EXEC dbo.usp_Flow_CopyData @UserID=2, @SourceObject=N'Attendance', @DestinationObject=N'Student'; END TRY
BEGIN CATCH PRINT CONCAT('F07 expected block: ', ERROR_MESSAGE()); END CATCH;
GO
-- F07b: Top Secret Users (4) -> Grades (3), downward flow by Admin (expected BLOCK)
BEGIN TRY EXEC dbo.usp_Flow_CopyData @UserID=1, @SourceObject=N'Users', @DestinationObject=N'Grades'; END TRY
BEGIN CATCH PRINT CONCAT('F07b expected block: ', ERROR_MESSAGE()); END CATCH;
GO
-- F08: Course (1) -> Grades (3), upward flow (expected ALLOW)
EXEC dbo.usp_Flow_CopyData @UserID=2, @SourceObject=N'Course', @DestinationObject=N'Grades';
GO
-- F09: Student (2) -> Instructor (2), same-level flow (expected ALLOW)
EXEC dbo.usp_Flow_CopyData @UserID=2, @SourceObject=N'Student', @DestinationObject=N'Instructor';
GO
-- F12: TA attempts generic data movement (expected BLOCK by role)
BEGIN TRY EXEC dbo.usp_Flow_CopyData @UserID=3, @SourceObject=N'Course', @DestinationObject=N'Grades'; END TRY
BEGIN CATCH PRINT CONCAT('F12 expected block: ', ERROR_MESSAGE()); END CATCH;
GO
-- F12b: Invalid user (expected BLOCK)
BEGIN TRY EXEC dbo.usp_Flow_CopyData @UserID=9999, @SourceObject=N'Course', @DestinationObject=N'Grades'; END TRY
BEGIN CATCH PRINT CONCAT('F12b expected block: ', ERROR_MESSAGE()); END CATCH;
GO

/* ---------- Publishing to a public (Unclassified) object ---------- */
-- F10: Publish Secret source data to public Course (expected BLOCK)
BEGIN TRY EXEC dbo.usp_Flow_PublishCourseNote @UserID=2, @CourseID=1, @SourceClassification=3, @PublicNote=N'Confidential grade summary'; END TRY
BEGIN CATCH PRINT CONCAT('F10 expected block: ', ERROR_MESSAGE()); END CATCH;
GO
-- F11: Publish Unclassified note to Course (expected ALLOW)
EXEC dbo.usp_Flow_PublishCourseNote @UserID=2, @CourseID=1, @SourceClassification=1, @PublicNote=N'Welcome to the course.';
GO
-- F11b: Student tries to publish a note (expected BLOCK by role)
BEGIN TRY EXEC dbo.usp_Flow_PublishCourseNote @UserID=4, @CourseID=1, @SourceClassification=1, @PublicNote=N'x'; END TRY
BEGIN CATCH PRINT CONCAT('F11b expected block: ', ERROR_MESSAGE()); END CATCH;
GO

/* ---------- Review of denied flow attempts (Admin) ---------- */
-- F13: all FLOW* denials in the audit trail
SELECT * FROM dbo.vw_FlowViolations ORDER BY AuditTime DESC;
GO
