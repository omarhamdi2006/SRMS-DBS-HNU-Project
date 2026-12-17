# SRMS – Member 3 and Member 4 deliverables

## Run order in SSMS (SQL Server 2016 SP1 or newer)
1. `01_SRMS_Schema.sql`  (Member 1)
2. `02_SRMS_Encryption_RBAC.sql`  (Member 1 + 2)
3. `Member3_MLS_Inference/30_MLS_Inference.sql`
4. `Member3_MLS_Inference/31_MLS_Inference_Tests.sql`
5. `Member4_FlowControl/40_FlowControl.sql`
6. `Member4_FlowControl/41_FlowControl_Tests.sql`

## What was wrong in the ChatGPT files (and the fix)
| Problem | Fix |
|---|---|
| Grades were read with `CONVERT(VARCHAR, DecryptByKey(...))`, but 02 stores them as `DECIMAL → VARBINARY` → conversion error | Read with `CONVERT(DECIMAL(5,2), DecryptByKey(...))` |
| Procedures threw "Open SRMS_AES_Key…" unless the key was opened by hand | Procedures open and close the key themselves (`usp_MLS_OpenKey/CloseKey`), safe if already open |
| Created a second set of roles `srms_*_role`, different from Member 2's `Admin/Instructor/TA/Student/Guest` | Grants now go to Member 2's roles |
| `SaveGrade` inserted duplicate rows for the same student/course | Upsert (update if exists) |
| Tests expected 3 students in Course 1 but sample data has 2 | `31` adds an idempotent 3rd student (Lina Samir) |
| `NOT IN` with a NULL role let an invalid user pass in `usp_Flow_PublishCourseNote` | Explicit `IS NULL` check |
| Views for TA/Student had no GRANT; no QUOTED_IDENTIFIER setting (breaks on tables with filtered indexes when run via sqlcmd) | Grants/denies added, `SET QUOTED_IDENTIFIER ON` at the top |
| Student/TA statistics could show other courses | Restricted to the user's own courses, still K ≥ 3 |
| GUI export check ignored clearance (Guest could "export" Confidential) | No Read Up check added to `usp_Flow_CheckGuiAction` |

## Design decisions to mention in the demo / report
* **No Write Down:** `fn_CanWrite(clearance, classification)` allows a write only if clearance ≤ classification.
  Admin (Top Secret) is therefore blocked from writing Secret grades/attendance through Member 3's procedures (test W01/W02).
  Admin still edits grades through Member 2's `usp_UpsertGrade` (RBAC module).
* **Own records:** a student reads their own published grades and own attendance (security matrix) – treated as controlled release of the owner's data.
* **Flow Control:** two layers – SQL (`fn_CanFlow`, `usp_Flow_CopyData`, `usp_Flow_PublishCourseNote`, `usp_Flow_CheckGuiAction`) and GUI (`FlowGuard.cs`: copy/paste disabled, empty context menu, Print Screen clears the clipboard, window excluded from screen capture, Export/Save/Print/Copy buttons ask SQL first).

## GUI files (C#, WinForms, no designer files)
| File | Owner | Open with |
|---|---|---|
| `Member3_MLS_Inference/InstructorForm.cs` | Member 3 | `new InstructorForm(connStr, userId).Show()` |
| `Member4_FlowControl/TAForm.cs` | Member 4 | `new TAForm(connStr, userId).Show()` |
| `Member4_FlowControl/StudentForm.cs` | Member 4 | `new StudentForm(connStr, userId).Show()` |
| `Member4_FlowControl/GuestForm.cs` | Member 4 | `new GuestForm(connStr, userId).Show()` |
| `Member4_FlowControl/FlowGuard.cs` | Member 4 | helper used by the three forms above |

* They use `System.Data.SqlClient`. If the solution uses `Microsoft.Data.SqlClient`, change the `using` line only.
* Optional one-liner at start-up so the Instructor's Secret grids are also copy-protected: `InstructorForm.ProtectSecretPanel = FlowGuard.Protect;`
* The login form (Member 1) should open the form that matches the role it detects and pass the `UserID`.

## Notes for the other members
* 02's test TC-RBAC-05 changes user 5 (Student2) into a TA. Re-create or restore that user before demoing the Student screen with `stu2`.
* The Student screen calls Member 2's `usp_ViewOwnProfile` and the Guest screen calls `usp_ViewPublicCourseInfo`.
