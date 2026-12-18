/* ============================================================================
   SRMS - Secure Student Records Management System
   PART B: Role Request Workflow  (Member 5 deliverable)
   Target : SQL Server 2019+   Database: SecureSRMS
   Schema : the team's existing Users / RoleRequests tables

   WHAT THIS SCRIPT ADDS
     PART 1  (merge into the team database)
       dbo.SRMS_Config                   - names the trusted application login
       dbo.RoleRequestAuditLog           - audit trail for the workflow
       dbo.sp_RR_GetCallerContext        - who is calling (UserID / Role / Clearance)
       dbo.sp_RR_AssertRole              - RBAC gate used by every procedure
       dbo.sp_RR_SubmitRoleRequest       - Student->TA, TA->Instructor, status Pending
       dbo.sp_RR_ListPendingRoleRequests - Admin dashboard list
       dbo.sp_RR_ApproveRoleRequest      - Admin: Users.Role = requested role + Approved
       dbo.sp_RR_DenyRoleRequest         - Admin: status only, role untouched
       dbo.sp_RR_ListMyRoleRequests      - a user's own request history
       dbo.sp_RR_GetCallerInfo           - what the GUI needs after login
       dbo.sp_RR_ReadPendingRequests     - internal, EXECUTE AS OWNER, decrypts usernames
       role SRMS_App + EXECUTE grants + DENY on the base tables

     PART 2  (demo harness - delete once the team's own login and data exist)
       dbo.sp_RR_DemoLogin               - username/password check against Users
       demo users admin1 / ta1 / student1 / guest1

   Every procedure re-checks the caller's role inside the database, so the GUI
   can be bypassed (SSMS, a tampered client) and the rules still hold.
   ============================================================================ */

USE SecureSRMS;
GO
SET ANSI_NULLS ON;
SET QUOTED_IDENTIFIER ON;
GO

/* ============================================================================
   PART 1 - ROLE REQUEST WORKFLOW
   ============================================================================ */

/* ---------------------------------------------------------------------------
   1.1  Configuration: which login may set the session identity.
   Change the value to your application's SQL login. When every user has their
   own database principal this row is never used.
   --------------------------------------------------------------------------- */
IF OBJECT_ID(N'dbo.SRMS_Config', N'U') IS NULL
BEGIN
    CREATE TABLE dbo.SRMS_Config
    (
        ConfigKey   NVARCHAR(64)  NOT NULL CONSTRAINT PK_SRMS_Config PRIMARY KEY,
        ConfigValue NVARCHAR(256) NOT NULL
    );
END
GO
IF NOT EXISTS (SELECT 1 FROM dbo.SRMS_Config WHERE ConfigKey = N'AppLogin')
    INSERT dbo.SRMS_Config (ConfigKey, ConfigValue) VALUES (N'AppLogin', N'srms_app');
GO

/* ---------------------------------------------------------------------------
   1.2  Audit trail.  Privilege changes are the most sensitive writes in the
   system, so every submit / approve / deny / refusal is recorded.
   --------------------------------------------------------------------------- */
IF OBJECT_ID(N'dbo.RoleRequestAuditLog', N'U') IS NULL
BEGIN
    CREATE TABLE dbo.RoleRequestAuditLog
    (
        AuditID     BIGINT IDENTITY(1,1) NOT NULL CONSTRAINT PK_RoleRequestAuditLog PRIMARY KEY,
        EventTime   DATETIME2(0)   NOT NULL CONSTRAINT DF_RRAudit_Time DEFAULT SYSDATETIME(),
        DbPrincipal SYSNAME        NOT NULL,   -- USER_NAME() of the caller
        UserID      INT            NULL,       -- resolved SRMS user
        [Role]      NVARCHAR(20)   NULL,
        Action      NVARCHAR(60)   NOT NULL,
        RequestID   INT            NULL,
        TargetUser  INT            NULL,
        Outcome     NVARCHAR(20)   NOT NULL,   -- SUCCESS / DENIED / FAILED
        Detail      NVARCHAR(1000) NULL
    );
END
GO

/* ---------------------------------------------------------------------------
   1.3  Who is calling?

   Two supported deployment shapes:
     (a) one database principal per user -> the principal name is matched to
         Users.UsernameHash = SHA2_256(LOWER(username))
     (b) a single application login      -> the login named in SRMS_Config may
         set SESSION_CONTEXT('SRMS_UserID') after it authenticates; dbo
         (SSMS, setup scripts) may do the same.

   The session-context path is honoured ONLY for those two principals, so an
   ordinary user cannot point the session at somebody else's account.
   --------------------------------------------------------------------------- */
CREATE OR ALTER PROCEDURE dbo.sp_RR_GetCallerContext
    @UserID    INT           = NULL OUTPUT,
    @Role      NVARCHAR(20)  = NULL OUTPUT,
    @Clearance INT           = NULL OUTPUT,
    @Principal SYSNAME       = NULL OUTPUT
AS
BEGIN
    SET NOCOUNT ON;

    DECLARE @AppLogin SYSNAME, @Ctx INT;

    SET @Principal = USER_NAME();
    SELECT @AppLogin = ConfigValue FROM dbo.SRMS_Config WHERE ConfigKey = N'AppLogin';

    -- (a) database principal named after the user
    SELECT TOP (1)
           @UserID = UserID, @Role = [Role], @Clearance = ClearanceLevel
      FROM dbo.Users
     WHERE UsernameHash = HASHBYTES('SHA2_256',
              CONVERT(NVARCHAR(128), LOWER(LTRIM(RTRIM(@Principal)))));

    -- (b) trusted application login / dbo using the session context
    IF @UserID IS NULL AND (@Principal = N'dbo' OR @Principal = @AppLogin)
    BEGIN
        SET @Ctx = TRY_CONVERT(INT, SESSION_CONTEXT(N'SRMS_UserID'));
        IF @Ctx IS NOT NULL
            SELECT TOP (1)
                   @UserID = UserID, @Role = [Role], @Clearance = ClearanceLevel
              FROM dbo.Users
             WHERE UserID = @Ctx;
    END

    IF @UserID IS NULL
    BEGIN
        DECLARE @msg NVARCHAR(2048) =
            N'SRMS: the caller could not be identified. Log in through the application, '
          + N'or connect with your own database principal. Principal: ' + @Principal;
        ;THROW 55001, @msg, 1;
    END
END
GO

/* ---------------------------------------------------------------------------
   1.4  RBAC gate.  Returns the caller's context and refuses anyone whose role
   is not in @AllowedRoles.  Every public procedure starts here, so there is
   exactly one place where access is decided.
   --------------------------------------------------------------------------- */
CREATE OR ALTER PROCEDURE dbo.sp_RR_AssertRole
    @AllowedRoles NVARCHAR(200),          -- 'Admin,Instructor' or NULL = any signed-in user
    @Operation    NVARCHAR(60),
    @UserID       INT          = NULL OUTPUT,
    @Role         NVARCHAR(20) = NULL OUTPUT,
    @Clearance    INT          = NULL OUTPUT
AS
BEGIN
    SET NOCOUNT ON;

    DECLARE @Principal SYSNAME;

    EXEC dbo.sp_RR_GetCallerContext
         @UserID = @UserID OUTPUT, @Role = @Role OUTPUT,
         @Clearance = @Clearance OUTPUT, @Principal = @Principal OUTPUT;

    IF @AllowedRoles IS NOT NULL
       AND CHARINDEX(N',' + @Role + N',', N',' + @AllowedRoles + N',') = 0
    BEGIN
        INSERT dbo.RoleRequestAuditLog
               (DbPrincipal, UserID, [Role], Action, Outcome, Detail)
        VALUES (@Principal, @UserID, @Role, @Operation, N'DENIED',
                N'Role ' + @Role + N' is not permitted to run ' + @Operation);

        DECLARE @msg NVARCHAR(2048) =
            N'SRMS: access denied. Role ' + @Role + N' cannot perform ' + @Operation + N'.';
        ;THROW 55002, @msg, 1;
    END
END
GO

/* ---------------------------------------------------------------------------
   1.5  SUBMIT.  A Student may request TA, a TA may request Instructor.
   Nothing about the user's role changes here - the row is only recorded as
   Pending.  The unique filtered index UX_RoleRequests_OnePending (already in
   the schema) guarantees a single open request per user.
   --------------------------------------------------------------------------- */
CREATE OR ALTER PROCEDURE dbo.sp_RR_SubmitRoleRequest
    @RequestedRole NVARCHAR(20),
    @Reason        NVARCHAR(500),
    @Comments      NVARCHAR(500) = NULL,
    @RequestID     INT = NULL OUTPUT
AS
BEGIN
    SET NOCOUNT ON;
    SET XACT_ABORT ON;

    DECLARE @UserID INT, @Role NVARCHAR(20), @Clearance INT;

    -- only the two roles the schema allows to request an upgrade
    EXEC dbo.sp_RR_AssertRole @AllowedRoles = N'Student,TA', @Operation = N'SubmitRoleRequest',
         @UserID = @UserID OUTPUT, @Role = @Role OUTPUT, @Clearance = @Clearance OUTPUT;

    -- ---- input validation -------------------------------------------------
    IF @RequestedRole IS NULL OR @RequestedRole NOT IN (N'TA', N'Instructor')
    BEGIN
        DECLARE @m1 NVARCHAR(2048) = N'SRMS: the requested role must be TA or Instructor.';
        ;THROW 55003, @m1, 1;
    END

    IF @Reason IS NULL OR LTRIM(RTRIM(@Reason)) = N''
    BEGIN
        DECLARE @m2 NVARCHAR(2048) = N'SRMS: a reason is required.';
        ;THROW 55003, @m2, 1;
    END

    IF LEN(LTRIM(RTRIM(@Reason))) < 10
    BEGIN
        DECLARE @m3 NVARCHAR(2048) = N'SRMS: the reason must be at least 10 characters.';
        ;THROW 55003, @m3, 1;
    END

    -- ---- the upgrade must be one step up, never a jump --------------------
    IF (@Role = N'Student' AND @RequestedRole <> N'TA')
       OR (@Role = N'TA' AND @RequestedRole <> N'Instructor')
    BEGIN
        DECLARE @m4 NVARCHAR(2048) =
            N'SRMS: a ' + @Role + N' cannot request the role ' + @RequestedRole + N'.';
        ;THROW 55004, @m4, 1;
    END

    BEGIN TRY
        BEGIN TRANSACTION;

        INSERT dbo.RoleRequests (UserID, CurrentRole, RequestedRole, Reason, Comments, [Status])
        VALUES (@UserID, @Role, @RequestedRole,
                LTRIM(RTRIM(@Reason)),
                NULLIF(LTRIM(RTRIM(ISNULL(@Comments, N''))), N''),
                N'Pending');

        SET @RequestID = SCOPE_IDENTITY();

        INSERT dbo.RoleRequestAuditLog
               (DbPrincipal, UserID, [Role], Action, RequestID, TargetUser, Outcome, Detail)
        VALUES (USER_NAME(), @UserID, @Role, N'SubmitRoleRequest', @RequestID, @UserID, N'SUCCESS',
                N'Requested ' + @RequestedRole);

        COMMIT TRANSACTION;
    END TRY
    BEGIN CATCH
        IF @@TRANCOUNT > 0 ROLLBACK TRANSACTION;

        IF ERROR_NUMBER() IN (2601, 2627)      -- the one-pending-request index
        BEGIN
            INSERT dbo.RoleRequestAuditLog
                   (DbPrincipal, UserID, [Role], Action, TargetUser, Outcome, Detail)
            VALUES (USER_NAME(), @UserID, @Role, N'SubmitRoleRequest', @UserID, N'FAILED',
                    N'Duplicate pending request');

            DECLARE @m5 NVARCHAR(2048) =
                N'SRMS: you already have a pending role request. Wait for the Admin to review it.';
            ;THROW 55005, @m5, 1;
        END

        ;THROW;
    END CATCH
END
GO

/* ---------------------------------------------------------------------------
   1.6  Internal reader.  Runs as the owner so it can open the AES key and
   decrypt Users.UsernameEnc.  It performs NO authorization - the caller has
   already been checked, and EXECUTE is granted to nobody, so it cannot be
   reached directly.
   --------------------------------------------------------------------------- */
CREATE OR ALTER PROCEDURE dbo.sp_RR_ReadPendingRequests
WITH EXECUTE AS OWNER
AS
BEGIN
    SET NOCOUNT ON;

    DECLARE @KeyOpen BIT = 0;

    IF EXISTS (SELECT 1 FROM sys.symmetric_keys WHERE name = N'SRMS_AES_Key')
       AND EXISTS (SELECT 1 FROM sys.certificates   WHERE name = N'SRMS_DataCert')
    BEGIN
        BEGIN TRY
            OPEN SYMMETRIC KEY SRMS_AES_Key DECRYPTION BY CERTIFICATE SRMS_DataCert;
            SET @KeyOpen = 1;
        END TRY
        BEGIN CATCH
            SET @KeyOpen = 0;     -- encryption layer not usable yet: degrade, do not fail
        END CATCH
    END

    IF @KeyOpen = 1
    BEGIN
        SELECT r.RequestID,
               u.UserID,
               CONVERT(NVARCHAR(100), DecryptByKey(u.UsernameEnc)) AS Username,
               r.CurrentRole,
               r.RequestedRole,
               r.Reason,
               r.Comments,
               r.DateSubmitted,
               r.[Status]
          FROM dbo.RoleRequests r
          JOIN dbo.Users u ON u.UserID = r.UserID
         WHERE r.[Status] = N'Pending'
         ORDER BY r.DateSubmitted;
    END
    ELSE
    BEGIN
        SELECT r.RequestID,
               u.UserID,
               N'(user #' + CONVERT(NVARCHAR(10), u.UserID) + N' - encryption key not open)' AS Username,
               r.CurrentRole,
               r.RequestedRole,
               r.Reason,
               r.Comments,
               r.DateSubmitted,
               r.[Status]
          FROM dbo.RoleRequests r
          JOIN dbo.Users u ON u.UserID = r.UserID
         WHERE r.[Status] = N'Pending'
         ORDER BY r.DateSubmitted;
    END

    IF @KeyOpen = 1 CLOSE SYMMETRIC KEY SRMS_AES_Key;
END
GO

/* ---------------------------------------------------------------------------
   1.7  ADMIN DASHBOARD LIST.  Admin only; returns the columns the brief asks
   for: username, current role, requested role, reason, date, status.
   --------------------------------------------------------------------------- */
CREATE OR ALTER PROCEDURE dbo.sp_RR_ListPendingRoleRequests
AS
BEGIN
    SET NOCOUNT ON;

    DECLARE @UserID INT, @Role NVARCHAR(20), @Clearance INT;

    EXEC dbo.sp_RR_AssertRole @AllowedRoles = N'Admin', @Operation = N'ListPendingRoleRequests',
         @UserID = @UserID OUTPUT, @Role = @Role OUTPUT, @Clearance = @Clearance OUTPUT;

    EXEC dbo.sp_RR_ReadPendingRequests;
END
GO

/* ---------------------------------------------------------------------------
   1.8  APPROVE.  The only path in the system that changes Users.Role, and it
   is reachable by Admin alone.  One transaction, so the role change and the
   request status can never disagree.
   --------------------------------------------------------------------------- */
CREATE OR ALTER PROCEDURE dbo.sp_RR_ApproveRoleRequest
    @RequestID INT,
    @Comments  NVARCHAR(500) = NULL
AS
BEGIN
    SET NOCOUNT ON;
    SET XACT_ABORT ON;

    DECLARE @UserID INT, @Role NVARCHAR(20), @Clearance INT;
    DECLARE @TargetUser INT, @CurrentRole NVARCHAR(20), @RequestedRole NVARCHAR(20), @Status NVARCHAR(10);

    EXEC dbo.sp_RR_AssertRole @AllowedRoles = N'Admin', @Operation = N'ApproveRoleRequest',
         @UserID = @UserID OUTPUT, @Role = @Role OUTPUT, @Clearance = @Clearance OUTPUT;

    BEGIN TRY
        BEGIN TRANSACTION;

        SELECT @TargetUser    = UserID,
               @CurrentRole   = CurrentRole,
               @RequestedRole = RequestedRole,
               @Status        = [Status]
          FROM dbo.RoleRequests WITH (UPDLOCK, HOLDLOCK)
         WHERE RequestID = @RequestID;

        IF @TargetUser IS NULL
        BEGIN
            DECLARE @m1 NVARCHAR(2048) = N'SRMS: request not found.';
            ;THROW 55006, @m1, 1;
        END

        IF @Status <> N'Pending'
        BEGIN
            DECLARE @m2 NVARCHAR(2048) =
                N'SRMS: only a Pending request can be approved (this one is ' + @Status + N').';
            ;THROW 55006, @m2, 1;
        END

        -- the user's role must still be the one the request was based on
        IF NOT EXISTS (SELECT 1 FROM dbo.Users WHERE UserID = @TargetUser AND [Role] = @CurrentRole)
        BEGIN
            DECLARE @m3 NVARCHAR(2048) =
                N'SRMS: the user role changed after this request was submitted. Deny it and ask for a new request.';
            ;THROW 55006, @m3, 1;
        END

        UPDATE dbo.Users SET [Role] = @RequestedRole WHERE UserID = @TargetUser;

        /* Optional: if your team's clearance policy says a TA is cleared to
           Secret (attendance is classified Secret), uncomment the next block so
           the promotion also lifts the clearance.  It never lowers clearance.
        UPDATE dbo.Users
           SET ClearanceLevel = 3
         WHERE UserID = @TargetUser AND ClearanceLevel < 3;
        */

        UPDATE dbo.RoleRequests
           SET [Status]   = N'Approved',
               ReviewedBy = @UserID,
               ReviewedAt = GETDATE(),
               Comments   = COALESCE(NULLIF(LTRIM(RTRIM(ISNULL(@Comments, N''))), N''), Comments)
         WHERE RequestID = @RequestID;

        INSERT dbo.RoleRequestAuditLog
               (DbPrincipal, UserID, [Role], Action, RequestID, TargetUser, Outcome, Detail)
        VALUES (USER_NAME(), @UserID, @Role, N'ApproveRoleRequest', @RequestID, @TargetUser, N'SUCCESS',
                N'Role changed ' + @CurrentRole + N' -> ' + @RequestedRole);

        COMMIT TRANSACTION;
    END TRY
    BEGIN CATCH
        IF @@TRANCOUNT > 0 ROLLBACK TRANSACTION;

        INSERT dbo.RoleRequestAuditLog
               (DbPrincipal, UserID, [Role], Action, RequestID, TargetUser, Outcome, Detail)
        VALUES (USER_NAME(), @UserID, @Role, N'ApproveRoleRequest', @RequestID, @TargetUser, N'FAILED',
                LEFT(ERROR_MESSAGE(), 900));

        ;THROW;
    END CATCH
END
GO

/* ---------------------------------------------------------------------------
   1.9  DENY.  Status only.  Users.Role is never touched, and the procedure
   proves it by reading the role back after the update.
   --------------------------------------------------------------------------- */
CREATE OR ALTER PROCEDURE dbo.sp_RR_DenyRoleRequest
    @RequestID INT,
    @Comments  NVARCHAR(500) = NULL
AS
BEGIN
    SET NOCOUNT ON;
    SET XACT_ABORT ON;

    DECLARE @UserID INT, @Role NVARCHAR(20), @Clearance INT;
    DECLARE @TargetUser INT, @Status NVARCHAR(10), @RoleBefore NVARCHAR(20), @RoleAfter NVARCHAR(20);

    EXEC dbo.sp_RR_AssertRole @AllowedRoles = N'Admin', @Operation = N'DenyRoleRequest',
         @UserID = @UserID OUTPUT, @Role = @Role OUTPUT, @Clearance = @Clearance OUTPUT;

    BEGIN TRY
        BEGIN TRANSACTION;

        SELECT @TargetUser = UserID, @Status = [Status]
          FROM dbo.RoleRequests WITH (UPDLOCK, HOLDLOCK)
         WHERE RequestID = @RequestID;

        IF @TargetUser IS NULL
        BEGIN
            DECLARE @m1 NVARCHAR(2048) = N'SRMS: request not found.';
            ;THROW 55006, @m1, 1;
        END

        IF @Status <> N'Pending'
        BEGIN
            DECLARE @m2 NVARCHAR(2048) =
                N'SRMS: only a Pending request can be denied (this one is ' + @Status + N').';
            ;THROW 55006, @m2, 1;
        END

        SELECT @RoleBefore = [Role] FROM dbo.Users WHERE UserID = @TargetUser;

        UPDATE dbo.RoleRequests
           SET [Status]   = N'Denied',
               ReviewedBy = @UserID,
               ReviewedAt = GETDATE(),
               Comments   = COALESCE(NULLIF(LTRIM(RTRIM(ISNULL(@Comments, N''))), N''), Comments)
         WHERE RequestID = @RequestID;

        SELECT @RoleAfter = [Role] FROM dbo.Users WHERE UserID = @TargetUser;

        IF @RoleAfter <> @RoleBefore
        BEGIN
            DECLARE @m3 NVARCHAR(2048) =
                N'SRMS: internal check failed - a denial must not change the user role.';
            ;THROW 55007, @m3, 1;
        END

        INSERT dbo.RoleRequestAuditLog
               (DbPrincipal, UserID, [Role], Action, RequestID, TargetUser, Outcome, Detail)
        VALUES (USER_NAME(), @UserID, @Role, N'DenyRoleRequest', @RequestID, @TargetUser, N'SUCCESS',
                N'Role left unchanged (' + @RoleAfter + N')');

        COMMIT TRANSACTION;
    END TRY
    BEGIN CATCH
        IF @@TRANCOUNT > 0 ROLLBACK TRANSACTION;

        INSERT dbo.RoleRequestAuditLog
               (DbPrincipal, UserID, [Role], Action, RequestID, TargetUser, Outcome, Detail)
        VALUES (USER_NAME(), @UserID, @Role, N'DenyRoleRequest', @RequestID, @TargetUser, N'FAILED',
                LEFT(ERROR_MESSAGE(), 900));

        ;THROW;
    END CATCH
END
GO

/* ---------------------------------------------------------------------------
   1.10  A user's own history (used by the "Request Role Upgrade" form).
   --------------------------------------------------------------------------- */
CREATE OR ALTER PROCEDURE dbo.sp_RR_ListMyRoleRequests
AS
BEGIN
    SET NOCOUNT ON;

    DECLARE @UserID INT, @Role NVARCHAR(20), @Clearance INT;

    EXEC dbo.sp_RR_AssertRole @AllowedRoles = NULL, @Operation = N'ListMyRoleRequests',
         @UserID = @UserID OUTPUT, @Role = @Role OUTPUT, @Clearance = @Clearance OUTPUT;

    SELECT RequestID, CurrentRole, RequestedRole, Reason, Comments,
           [Status], DateSubmitted, ReviewedAt
      FROM dbo.RoleRequests
     WHERE UserID = @UserID
     ORDER BY DateSubmitted DESC;
END
GO

/* ---------------------------------------------------------------------------
   1.11  What the GUI needs right after login: who am I, what may I do.
   --------------------------------------------------------------------------- */
CREATE OR ALTER PROCEDURE dbo.sp_RR_GetCallerInfo
AS
BEGIN
    SET NOCOUNT ON;

    DECLARE @UserID INT, @Role NVARCHAR(20), @Clearance INT, @Principal SYSNAME;

    EXEC dbo.sp_RR_GetCallerContext
         @UserID = @UserID OUTPUT, @Role = @Role OUTPUT,
         @Clearance = @Clearance OUTPUT, @Principal = @Principal OUTPUT;

    SELECT @UserID AS UserID, @Role AS [Role], @Clearance AS ClearanceLevel,
           CASE WHEN @Role = N'Admin' THEN CAST(1 AS BIT) ELSE CAST(0 AS BIT) END AS CanReviewRequests,
           CASE WHEN @Role IN (N'Student', N'TA') THEN CAST(1 AS BIT) ELSE CAST(0 AS BIT) END AS CanRequestUpgrade;
END
GO

/* ============================================================================
   PART 1 (continued) - PERMISSIONS
   The GUI never touches a table.  It gets EXECUTE on the procedures and
   nothing else; the base tables are denied even if someone connects with the
   application login and tries to read them directly.
   ============================================================================ */

USE SecureSRMS;
GO

IF DATABASE_PRINCIPAL_ID(N'SRMS_App') IS NULL
    CREATE ROLE SRMS_App;
GO

GRANT EXECUTE ON dbo.sp_RR_GetCallerInfo          TO SRMS_App;
GRANT EXECUTE ON dbo.sp_RR_SubmitRoleRequest      TO SRMS_App;
GRANT EXECUTE ON dbo.sp_RR_ListPendingRoleRequests TO SRMS_App;
GRANT EXECUTE ON dbo.sp_RR_ApproveRoleRequest     TO SRMS_App;
GRANT EXECUTE ON dbo.sp_RR_DenyRoleRequest        TO SRMS_App;
GRANT EXECUTE ON dbo.sp_RR_ListMyRoleRequests     TO SRMS_App;
GO

DENY SELECT, INSERT, UPDATE, DELETE ON dbo.Users        TO SRMS_App;
DENY SELECT, INSERT, UPDATE, DELETE ON dbo.RoleRequests TO SRMS_App;
GO

/* Add your application login (or the Windows account running the app) to the
   role once, for example:

       ALTER ROLE SRMS_App ADD MEMBER [srms_app];
       -- or, for Windows authentication:
       CREATE USER [DOMAIN\student] FOR LOGIN [DOMAIN\student];
       ALTER ROLE SRMS_App ADD MEMBER [DOMAIN\student];

   The login also needs CONNECT on SecureSRMS, which it has by default.
*/

/* ============================================================================
   PART 2 - DEMO HARNESS  (delete this whole part once the team's own login
   procedure and user data are in place)
   ============================================================================ */

/* ---------------------------------------------------------------------------
   2.1  If the team's encryption layer is not installed yet, create the key
   objects this workflow needs, with the names the procedures expect.  If they
   already exist nothing happens, so this merges cleanly into the team script.
   --------------------------------------------------------------------------- */
USE master;
GO
IF NOT EXISTS (SELECT 1 FROM sys.symmetric_keys WHERE name = N'##MS_DatabaseMasterKey##')
BEGIN
    CREATE MASTER KEY ENCRYPTION BY PASSWORD = N'Srms!MasterKey#2026';
    OPEN MASTER KEY DECRYPTION BY PASSWORD = N'Srms!MasterKey#2026';
    ALTER MASTER KEY ADD ENCRYPTION BY SERVICE MASTER KEY;   -- so it opens by itself
    CLOSE MASTER KEY;
END
GO
USE SecureSRMS;
GO
IF NOT EXISTS (SELECT 1 FROM sys.certificates WHERE name = N'SRMS_DataCert')
    CREATE CERTIFICATE SRMS_DataCert
        WITH SUBJECT = N'SRMS data protection certificate',
             EXPIRY_DATE = N'20351231';
GO
IF NOT EXISTS (SELECT 1 FROM sys.symmetric_keys WHERE name = N'SRMS_AES_Key')
    CREATE SYMMETRIC KEY SRMS_AES_Key
        WITH ALGORITHM = AES_256
        ENCRYPTION BY CERTIFICATE SRMS_DataCert;
GO

/* ---------------------------------------------------------------------------
   2.2  Demo login.  Matches the schema's design: UsernameHash for the lookup,
   PasswordSalt + AES( SHA2_512( salt + password ) ) for the check.
   Replace with the team's own login procedure when it exists - nothing else in
   this script depends on it.
   --------------------------------------------------------------------------- */
CREATE OR ALTER PROCEDURE dbo.sp_RR_DemoLogin
    @Username NVARCHAR(100),
    @Password NVARCHAR(200)
WITH EXECUTE AS OWNER          -- needs the AES key, which a limited app login cannot open itself
AS
BEGIN
    SET NOCOUNT ON;

    DECLARE @UserID INT, @Salt VARBINARY(16), @PwdEnc VARBINARY(256),
            @Role NVARCHAR(20), @Clearance INT, @Stored VARBINARY(64), @Calc VARBINARY(64);

    SELECT @UserID = UserID, @Salt = PasswordSalt, @PwdEnc = [Password],
           @Role = [Role], @Clearance = ClearanceLevel
      FROM dbo.Users
     WHERE UsernameHash = HASHBYTES('SHA2_256',
              CONVERT(NVARCHAR(128), LOWER(LTRIM(RTRIM(@Username)))));

    IF @UserID IS NULL
    BEGIN
        DECLARE @m1 NVARCHAR(2048) = N'SRMS: invalid username or password.';
        ;THROW 55010, @m1, 1;
    END

    BEGIN TRY
        OPEN SYMMETRIC KEY SRMS_AES_Key DECRYPTION BY CERTIFICATE SRMS_DataCert;
    END TRY
    BEGIN CATCH
        DECLARE @m2 NVARCHAR(2048) = N'SRMS: the encryption key could not be opened. Run the team key script first.';
        ;THROW 55011, @m2, 1;
    END CATCH

    SET @Stored = DecryptByKey(@PwdEnc);
    SET @Calc   = HASHBYTES('SHA2_512', @Salt + CONVERT(VARBINARY(400), @Password));

    CLOSE SYMMETRIC KEY SRMS_AES_Key;

    IF @Stored IS NULL OR @Stored <> @Calc
    BEGIN
        INSERT dbo.RoleRequestAuditLog (DbPrincipal, UserID, [Role], Action, TargetUser, Outcome, Detail)
        VALUES (ORIGINAL_LOGIN(), NULL, NULL, N'Login', @UserID, N'FAILED', N'Bad password for user ' + CONVERT(NVARCHAR(10), @UserID));

        DECLARE @m3 NVARCHAR(2048) = N'SRMS: invalid username or password.';
        ;THROW 55010, @m3, 1;
    END

    INSERT dbo.RoleRequestAuditLog (DbPrincipal, UserID, [Role], Action, TargetUser, Outcome, Detail)
    VALUES (ORIGINAL_LOGIN(), @UserID, @Role, N'Login', @UserID, N'SUCCESS', NULL);

    SELECT @UserID AS UserID, @Role AS [Role], @Clearance AS ClearanceLevel;
END
GO

IF DATABASE_PRINCIPAL_ID(N'SRMS_App') IS NOT NULL
    GRANT EXECUTE ON dbo.sp_RR_DemoLogin TO SRMS_App;
GO

/* ---------------------------------------------------------------------------
   2.3  Demo users - one per role this workflow involves.
   Password for all of them:  Passw0rd!
   Change before any real use; they exist so the two forms can be demoed before
   the team's own user data is merged in.
   --------------------------------------------------------------------------- */
CREATE TABLE #demo (Id INT IDENTITY(1,1) PRIMARY KEY,
                     Username NVARCHAR(100), [Role] NVARCHAR(20), Clearance INT);
INSERT #demo (Username, [Role], Clearance) VALUES
    (N'admin1',   N'Admin',   4),
    (N'ta1',      N'TA',      2),
    (N'student1', N'Student', 2),
    (N'guest1',   N'Guest',   1);

DECLARE @i INT = 1, @max INT, @name NVARCHAR(100), @role NVARCHAR(20), @clr INT,
        @salt VARBINARY(16), @hash VARBINARY(64), @uhash VARBINARY(32);

SELECT @max = MAX(Id) FROM #demo;

OPEN SYMMETRIC KEY SRMS_AES_Key DECRYPTION BY CERTIFICATE SRMS_DataCert;

WHILE @i <= @max
BEGIN
    SELECT @name = Username, @role = [Role], @clr = Clearance FROM #demo WHERE Id = @i;

    SET @salt  = CRYPT_GEN_RANDOM(16);
    SET @hash  = HASHBYTES('SHA2_512', @salt + CONVERT(VARBINARY(400), N'Passw0rd!'));
    SET @uhash = HASHBYTES('SHA2_256', CONVERT(NVARCHAR(128), LOWER(@name)));

    IF NOT EXISTS (SELECT 1 FROM dbo.Users WHERE UsernameHash = @uhash)
        INSERT dbo.Users (UsernameHash, UsernameEnc, PasswordSalt, [Password], [Role], ClearanceLevel)
        VALUES (@uhash,
                EncryptByKey(KEY_GUID(N'SRMS_AES_Key'), @name),
                @salt,
                EncryptByKey(KEY_GUID(N'SRMS_AES_Key'), @hash),
                @role,
                @clr);

    SET @i += 1;
END

CLOSE SYMMETRIC KEY SRMS_AES_Key;
DROP TABLE #demo;
GO

PRINT N'Part B: role request workflow installed. Demo logins: admin1 / ta1 / student1 / guest1, password Passw0rd!';
GO
